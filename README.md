# Which resumption tickets can be kept after a cryptographic-policy change?

An OpenSSL 3.5.10 case study. Status: exploratory, one machine, one run. Not a new protocol and not a security proof.

## Question

A TLS 1.3 server changes its key-exchange policy. Invalidating every old ticket prevents the server from accepting it for resumption.
Can it instead keep the tickets whose origin still satisfies the new policy, without accepting the others for a use the policy forbids?

## Summary

1. **Default path (fresh key exchange on resumption, 0-RTT off): nothing to add.** After the server's group list was changed,
   stock OpenSSL and the selective policy both resumed 1,000 of 1,000 connections, and no session lacked approved key material.
   Invalidating all tickets forced 1,000 full handshakes for no gain under the delayed-break model used here.
2. **PSK-only resumption (`psk_ke`): selective enforcement earns its cost.** Stock accepted 341 sessions with no approved key
   material, and kept doing so in steady state. Selective accepted 0, resumed all 307 approved-origin tickets, and needed 693 full
   handshakes. Invalidate-all needed 1,000.
3. **0-RTT: the server's authority ends at acceptance.** With no client checking ticket history, 693 early-data flights were
   sent on withdrawn-origin tickets in all three server modes. Stock accepted 352 of them; selective and invalidate-all accepted 0.
   Rejection does not restore the confidentiality of bytes already sent. Only a client that knows the policy can avoid sending
   (341 sent when half the clients checked). So "invalidate all is safe" holds for what the server accepts, not for what stale clients send.
4. **Restraint.** Replaying the October 2026 BSI advice and the November 2026 structured-lattice result as "no withdrawal",
   stock and selective made identical decisions (1,000 of 1,000 resumed). Flushing on those advisories is an intentionally overbroad comparison.

Tracking the origin of resumption credentials is not a new idea: see Roy, "Post-Quantum TLS Migration" (ePrint 2026/1703), section 6.12.
What this repository adds is the measured behaviour of one library under specific configurations.

## Follow-up: client check for 0-RTT under an expiring policy

[spec/EARLY_DATA_POLICY.md](spec/EARLY_DATA_POLICY.md) adds a client-side check (`harness/edpolicy.h`) that permits early data
only under a current signed policy snapshot and an approved ticket history, and measures the stale window of a client that
misses a withdrawal. Reproduce: `cd harness && ./build.sh && python3 edrun.py ../results/early_data`.

## Policy model

See [spec/TWO_TICKETS.md](spec/TWO_TICKETS.md). In short:

- Each ticket records the set of key-exchange groups that contributed to its secret (its history).
- A use is prohibited if no contributor is approved under the current policy. Missing or unrecognised history counts as not approved.
- A resumed session's history is the ticket's history plus the fresh group, if there was a fresh exchange.
- 0-RTT data depends on the ticket's history only.
- The threat is delayed decryption of recorded traffic. Case HD instead forbids any reuse of a withdrawn-origin ticket.

The counters below are **policy classifications**, not demonstrated attacks.

## Setup

| Item | Value |
|---|---|
| TLS library | OpenSSL 3.5.10 (tag `openssl-3.5.10`), built from source |
| Provider | oqs-provider commit `976b509599a3051910881a82269281aff32061be` |
| liboqs | commit `d6f82bfb3b3b3e15e8f981045186565eeda386d7` (0.18.0-dev), minimal build: ML-KEM-768, HQC-1/3, FrodoKEM-640/976-AES |
| Group A (withdrawn in the hypothetical) | `X25519MLKEM768` |
| Group B (stays approved) | `x448_hqc3`; `x25519_frodo640aes` in HE and HF |
| Compiler, OS, CPU | gcc 11.4.0, Linux 6.8.0-1060-aws, Intel Xeon Platinum 8259CL, 8 vCPU |
| Go check | Go 1.27.5, `crypto/tls` |

Workload: 1,000 clients, sequential, loopback, single-threaded server, P-256 certificate verified by the client.
307 clients first connect with group B, 693 with group A. Half of the clients have the new policy ("updated": they lead with
an approved group and, unless stated, check ticket history before PSK-only resumption or 0-RTT). The mix is arbitrary; the share of eligible tickets scales the benefit directly.

Rounds: (1) full handshakes under the old policy, tickets issued; policy switch; (2) transition: every client reconnects with its ticket; (3) steady state: every client reconnects again.

Server modes:

- **Stock**: only the negotiated group list changes.
- **Invalidate all**: additionally ignores every ticket issued under the old policy version.
- **Selective**: additionally applies the policy model above to each ticket.

Cases (H = clearly hypothetical withdrawal of ML-KEM-768; R = replay of a real 2026 event):

| Case | Description |
|---|---|
| HA | `psk_dhe_ke`, 0-RTT off (OpenSSL and Go default path) |
| HB | `psk_dhe_ke` + 0-RTT; updated clients check ticket history |
| HB2 | `psk_dhe_ke` + 0-RTT; no client checks ticket history |
| HC | `psk_ke` (PSK-only resumption) |
| HD | `psk_dhe_ke`; policy forbids any reuse of a withdrawn-origin ticket |
| HE | as HC with a FrodoKEM hybrid as the approved group |
| HF | coarse label: both groups withdrawn but still negotiated |
| R1 | BSI advice of 1 October 2026 against Classic McEliece in new developments. No ticket depends on it; no withdrawal. `psk_dhe_ke` + 0-RTT |
| R2 | Structured-lattice result of 30 November 2026, not a practical break of ML-KEM. Watch only; no withdrawal. `psk_ke` |

## Decision counts (transition round, 1,000 connections)

| Case | Mode | Sessions without approved key material | Reuse of withdrawn-origin ticket | 0-RTT sent on such a ticket | 0-RTT accepted on such a ticket | Approved-origin tickets resumed | Full handshakes | Steady state: sessions without approved key material |
|---|---|---|---|---|---|---|---|---|
| HA | Stock | 0 | 693 | 0 | 0 | 307/307 | 0 | 0 |
| HA | Invalidate all | 0 | 0 | 0 | 0 | 0/307 | 1000 | 0 |
| HA | Selective | 0 | 693 | 0 | 0 | 307/307 | 0 | 0 |
| HC | Stock | 341 | 341 | 0 | 0 | 307/307 | 352 | 341 |
| HC | Invalidate all | 0 | 0 | 0 | 0 | 0/307 | 1000 | 0 |
| HC | Selective | 0 | 0 | 0 | 0 | 307/307 | 693 | 0 |
| HB2 | Stock | 0 | 352 | 693 | 352 | 307/307 | 341 | 0 |
| HB2 | Invalidate all | 0 | 0 | 693 | 0 | 0/307 | 1000 | 0 |
| HB2 | Selective | 0 | 352 | 693 | 0 | 307/307 | 341 | 0 |
| HB | Stock | 0 | 352 | 341 | 0 | 307/307 | 341 | 0 |
| HB | Invalidate all | 0 | 0 | 341 | 0 | 0/307 | 1000 | 0 |
| HB | Selective | 0 | 352 | 341 | 0 | 307/307 | 341 | 0 |
| HD | Stock | 0 | 693 | 0 | 0 | 307/307 | 0 | 0 |
| HD | Invalidate all | 0 | 0 | 0 | 0 | 0/307 | 1000 | 0 |
| HD | Selective | 0 | 0 | 0 | 0 | 307/307 | 693 | 0 |
| HE | Stock | 341 | 341 | 0 | 0 | 307/307 | 352 | 341 |
| HE | Invalidate all | 0 | 0 | 0 | 0 | 0/307 | 1000 | 0 |
| HE | Selective | 0 | 0 | 0 | 0 | 307/307 | 693 | 0 |
| HF | Stock | 1000 | 493 | 0 | 0 | 0/0 | 507 | 1000 |
| HF | Invalidate all | 1000 | 0 | 0 | 0 | 0/0 | 1000 | 1000 |
| HF | Selective | 1000 | 0 | 0 | 0 | 0/0 | 1000 | 1000 |
| R1 | Stock | 0 | 0 | 0 | 0 | 1000/1000 | 0 | 0 |
| R1 | Invalidate all | 0 | 0 | 0 | 0 | 0/1000 | 1000 | 0 |
| R1 | Selective | 0 | 0 | 0 | 0 | 1000/1000 | 0 | 0 |
| R2 | Stock | 0 | 0 | 0 | 0 | 1000/1000 | 0 | 0 |
| R2 | Invalidate all | 0 | 0 | 0 | 0 | 0/1000 | 1000 | 0 |
| R2 | Selective | 0 | 0 | 0 | 0 | 1000/1000 | 0 | 0 |

Reading the table:

- "Reuse of withdrawn-origin ticket" is prohibited only in HD. In the other cases a fresh approved exchange makes the resumed session acceptable under the delayed-break model.
- "Approved-origin tickets resumed" counts tickets whose origin is still approved. In HA the other 693 resumptions are also permitted, because the fresh approved exchange supplies approved key material.
- HF shows that discarding tickets is not enough when the fallback handshake itself violates policy. Stock completed 507 full handshakes and 493 resumptions; invalidate-all and selective each completed 1,000 full handshakes. In all three modes, all 1,000 sessions lacked approved key material.
- In HB and HB2, 341 clients that still lead with the withdrawn group receive a HelloRetryRequest and a full handshake in every round.

### Cross-check

`harness/check.py` recomputes every count without the harness's `tainted()` function and without the history stored in tickets.
It uses only each client's fixed cohort (verified against the group negotiated in round 1), whether the client has the policy,
and the observed handshake (resumed, key share present in ServerHello, negotiated group, early data sent and accepted).
It rebuilds ticket histories in Python, compares with the harness counters, and compares the transition round with a cohort-only prediction.
Result: 0 mismatches over 27 runs ([results/check_1000.txt](results/check_1000.txt)). The check shares the policy rule itself with the harness; it is independent of the implementation, not of the model.

## Latency and CPU (exploratory)

One run, sequential clients, loopback, shared cloud VM. p95 varies by several milliseconds between identical configurations, so differences between modes in the same case are not reliable. Only the large gaps (PSK-only resumption versus a full handshake) should be read from this table.

| Case | Mode | Transition p50 / p95 (ms) | Transition server CPU (ms/conn) | Steady p50 / p95 (ms) | Steady server CPU (ms/conn) |
|---|---|---|---|---|---|
| HA | Stock | 3.96 / 8.65 | 2.10 | 3.36 / 8.25 | 1.88 |
| HA | Invalidate all | 3.83 / 8.38 | 1.90 | 3.43 / 8.41 | 2.13 |
| HA | Selective | 3.30 / 7.62 | 1.99 | 3.18 / 5.63 | 1.62 |
| HC | Stock | 1.36 / 7.51 | 1.03 | 1.09 / 3.14 | 0.42 |
| HC | Invalidate all | 3.97 / 8.79 | 2.09 | 1.12 / 3.48 | 0.51 |
| HC | Selective | 3.77 / 8.09 | 1.74 | 1.18 / 4.39 | 0.49 |
| HB2 | Stock | 3.91 / 9.62 | 2.18 | 3.95 / 9.16 | 2.15 |
| HB2 | Invalidate all | 3.81 / 8.21 | 1.80 | 3.89 / 9.24 | 2.19 |
| HB2 | Selective | 3.58 / 8.56 | 1.91 | 3.54 / 7.62 | 1.68 |
| HB | Stock | 3.36 / 6.57 | 1.90 | 3.53 / 7.66 | 2.02 |
| HB | Invalidate all | 3.76 / 7.50 | 1.83 | 3.66 / 9.36 | 1.80 |
| HB | Selective | 3.19 / 4.41 | 1.63 | 3.30 / 6.74 | 1.70 |
| HD | Stock | 3.90 / 8.61 | 2.04 | 3.78 / 9.41 | 2.24 |
| HD | Invalidate all | 3.89 / 8.74 | 1.98 | 3.25 / 7.09 | 1.89 |
| HD | Selective | 3.84 / 8.66 | 1.96 | 3.63 / 8.64 | 2.11 |
| HE | Stock | 1.52 / 6.40 | 1.25 | 1.32 / 3.19 | 0.44 |
| HE | Invalidate all | 5.04 / 12.21 | 2.98 | 1.35 / 3.52 | 0.53 |
| HE | Selective | 4.53 / 10.33 | 2.04 | 1.34 / 3.72 | 0.57 |
| HF | Stock | 1.65 / 5.27 | 1.21 | 1.92 / 8.47 | 1.44 |
| HF | Invalidate all | 4.07 / 7.45 | 1.63 | 1.89 / 7.98 | 1.36 |
| HF | Selective | 4.03 / 6.89 | 1.54 | 4.14 / 8.13 | 1.77 |
| R1 | Stock | 1.57 / 5.92 | 1.13 | 2.12 / 7.29 | 1.17 |
| R1 | Invalidate all | 1.95 / 6.44 | 1.11 | 1.55 / 6.31 | 1.39 |
| R1 | Selective | 1.39 / 5.91 | 1.07 | 1.49 / 5.84 | 1.16 |
| R2 | Stock | 1.01 / 1.75 | 0.49 | 1.00 / 2.27 | 0.40 |
| R2 | Invalidate all | 2.17 / 7.17 | 1.27 | 1.01 / 2.28 | 0.45 |
| R2 | Selective | 0.99 / 1.83 | 0.42 | 0.92 / 2.01 | 0.47 |

## Library observations

Scoped to the paths actually exercised.

- **OpenSSL 3.5.10, 0-RTT enabled with default anti-replay.** Tickets are stateful (a session-cache identifier), and on this path the
  callback set with `SSL_CTX_set_session_ticket_cb` was not invoked for decryption (`tls_parse_ctos_psk` calls `tls_get_stateful_ticket`).
  A ticket-refusal rule placed only in that callback had no effect in a test run. In the harness, `SSL_CTX_set_allow_early_data_cb`
  decides early-data acceptance, and refused sessions are removed from the session cache at the policy switch. Whether this is intended behaviour has not been checked with the OpenSSL project.
- **OpenSSL 3.5.10, ticket chains. Unverified over time.** Reading `tls_construct_new_session_ticket`, a ticket issued on a resumed
  connection gets `time = now`. If so, a chain of renewals has no total lifetime, which RFC 9846 section 4.7.1 recommends limiting. This is a source reading only; no time-based test was run.
- **Go 1.27.5.** A separate two-client check ([results/go_1.27.5_two_tickets.txt](results/go_1.27.5_two_tickets.txt)): the default server resumed
  the withdrawn-origin ticket after `CurvePreferences` changed, always with a fresh exchange (the server source requires `psk_dhe_ke`).
  `WrapSession`/`UnwrapSession` with `SessionState.Extra` implemented the selective rule. The matrix above is OpenSSL only.

## Limitations

- One run per configuration; no concurrency; loopback only; latency and CPU are exploratory.
- The counters classify uses against a policy. No attack is carried out.
- HD models a policy, not a demonstrated threat. For a hybrid origin such as `X25519MLKEM768`, withdrawing one component does not by itself make the PSK recoverable during its lifetime. The run measures the honest server's refusal and fallback decisions; it does not show that stale clients authenticate the right peer under that threat.
- The acceptance rule relies on the usual assumption that the TLS 1.3 key schedule keeps a secret confidential if either the PSK or the fresh exchange input is. Not proven here.
- The hypothetical withdrawal is hypothetical. Neither 2026 event justifies it.
- The harness server evaluates history against the current approved set, so it keeps contributors, not a single bit. A deployment that stores only a verdict cannot re-evaluate a later withdrawal.
- Client-side checks require the client to have the policy; nothing here distributes it.
- The harness is test code: single-threaded, no error recovery, not constant-time reviewed.

## Reproduce

```sh
cd harness
./build.sh                         # builds OpenSSL 3.5.10, liboqs, oqs-provider, ./tk  (needs git gcc g++ make perl cmake ninja python3; Go 1.27.5 for the Go check)
python3 matrix.py 1000 ../results  # writes results/raw/<case>_<mode>/ and results/results.json
python3 check.py ../results        # independent cross-check, writes results/checked.json
cd go && go run .                  # Go two-ticket check
```

Each `results/raw/<case>_<mode>/commands.txt` lists the exact server and client commands. `HB2` runs with `TK_UNAWARE=1`.
Session files, ticket metadata and the server certificate are created in a temporary directory and deleted after each run; the server key exists only in memory.

A reproduction from a fresh clone in a clean container is recorded in [REPRODUCTION.md](REPRODUCTION.md).

## Files

- `spec/TWO_TICKETS.md`: the one-page policy specification.
- `harness/tk.c`: server and client. `harness/run.py`: one configuration. `harness/matrix.py`: all cases. `harness/check.py`: cross-check.
- `results/raw/`: per-connection server and client logs. `results/matrix_1000.log`, `results/check_1000.txt`, `results/results.json`, `results/checked.json`.

## References

- RFC 9846, TLS 1.3: sections 2.2, 2.3, 4.3.10, 4.3.11, 4.7.1, 8, Appendix F.
- H. Roy, "Post-Quantum TLS Migration: A Systematization of Hybrid Handshakes, PSKs, KeyUpdate, and Certificate Strategies", ePrint 2026/1703, section 6.12.
- Ajith et al., topology-driven Tamarin verification of post-quantum migration paths, ePrint 2026/819. Policy-level model; does not cover ticket handling.
- OpenSSL 3.5 manual: `SSL_CTX_set_session_ticket_cb`, `SSL_read_early_data`.
- BSI, notes on Classic McEliece, 1 October 2026. Cloudflare, "PQ is still safe", on the November 2026 lattice result.
