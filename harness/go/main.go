package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"time"
)

func cert() tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	d, _ := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{d}, PrivateKey: k}
}

var withdrawn = map[tls.CurveID]bool{}
var selective bool

func serverCfg(c tls.Certificate) *tls.Config {
	cfg := &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS13}
	cfg.WrapSession = func(cs tls.ConnectionState, ss *tls.SessionState) ([]byte, error) {
		// lineage: carry forward the parent's groups, add this handshake's group
		ss.Extra = append(ss.Extra, []byte{byte(cs.CurveID >> 8), byte(cs.CurveID)})
		return cfg.EncryptTicket(cs, ss)
	}
	cfg.UnwrapSession = func(id []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
		ss, err := cfg.DecryptTicket(id, cs)
		if err != nil || ss == nil || !selective {
			return ss, err
		}
		clean := false
		for _, e := range ss.Extra {
			if len(e) == 2 && !withdrawn[tls.CurveID(uint16(e[0])<<8|uint16(e[1]))] {
				clean = true
			}
		}
		if !clean {
			return nil, nil // ignore ticket, continue with full handshake
		}
		return ss, nil
	}
	return cfg
}

func dial(addr string, cache tls.ClientSessionCache, curves []tls.CurveID, name string) {
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, ClientSessionCache: cache, CurvePreferences: curves, ServerName: name})
	if err != nil {
		fmt.Println("  dial error:", err)
		return
	}
	c.Write([]byte("x"))
	b := make([]byte, 1)
	c.Read(b)
	st := c.ConnectionState()
	fmt.Printf("  client %s: resumed=%v group=%v\n", name, st.DidResume, st.CurveID)
	c.Close()
}

func main() {
	A, B := tls.X25519MLKEM768, tls.X25519 // stand-ins: A = later withdrawn, B = still approved
	base := serverCfg(cert())
	cur := base.Clone()
	cur.CurvePreferences = []tls.CurveID{A, B}
	outer := &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return cur, nil }}
	ln, _ := tls.Listen("tcp", "127.0.0.1:0", outer)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { b := make([]byte, 1); c.Read(b); c.Write(b); time.Sleep(50 * time.Millisecond); c.Close() }(c)
		}
	}()
	addr := ln.Addr().String()
	for _, sel := range []bool{false, true} {
		selective = sel
		withdrawn = map[tls.CurveID]bool{}
		cur = base.Clone()
		cur.CurvePreferences = []tls.CurveID{A, B}
		ca, cb := tls.NewLRUClientSessionCache(4), tls.NewLRUClientSessionCache(4)
		fmt.Printf("selective=%v\n P1 full handshakes\n", sel)
		dial(addr, ca, []tls.CurveID{A, B}, "ticketA")
		dial(addr, cb, []tls.CurveID{B}, "ticketB")
		// policy change: A withdrawn, server only negotiates B
		withdrawn[A] = true
		n := base.Clone()
		n.CurvePreferences = []tls.CurveID{B}
		cur = n
		fmt.Println(" P2 (A withdrawn; server CurvePreferences=[B])")
		dial(addr, ca, []tls.CurveID{A, B}, "ticketA")
		dial(addr, cb, []tls.CurveID{B}, "ticketB")
		fmt.Println(" P2 again (tickets issued under P2)")
		dial(addr, ca, []tls.CurveID{A, B}, "ticketA")
		dial(addr, cb, []tls.CurveID{B}, "ticketB")
	}
}
