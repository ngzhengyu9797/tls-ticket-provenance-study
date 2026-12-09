# Two tickets, one policy change

Rules cited are from RFC 9846 (TLS 1.3): sections 2.2, 2.3, 4.3.10, 4.3.11, 4.7.1, 7.1, 8, Appendix F.

## Setting
- Server S issues tickets under policy version P1, which allows key-exchange groups G_x and G_y.
- Ticket A comes from a full handshake over G_x. Its only post-quantum protection rests on assumption X.
- Ticket B comes from a full handshake over G_y (assumption Y).
- Policy P2 withdraws X for post-quantum confidentiality. Y stays approved.
- Threat: an attacker records traffic now and breaks X later. X is not breakable during a ticket's lifetime.
- A stricter policy is listed separately: no reuse of a withdrawn-origin ticket at all.

## Key schedule facts (section 7.1)
    Early Secret     = Extract(0, PSK)                      -> 0-RTT keys, binder
    Handshake Secret = Extract(Derive(Early Secret), KEX)   -> handshake keys   (KEX = 0 in psk_ke)
    Main Secret      = Extract(Derive(Handshake Secret), 0) -> application keys, resumption secret
    next PSK         = Expand(resumption secret, ticket_nonce)
- Whoever recorded the G_x handshake and later breaks X learns that session's resumption secret and the ticket nonce, so PSK_A. Not PSK_B.
- 1-RTT keys of a resumed session depend on (PSK, fresh KEX). They stay secret if either input does (assumed, not proven here).
- 0-RTT keys depend on the PSK only.
- The RFC ties a ticket to its original connection only through the KDF hash (4.7.1), not the group.

## History rule
Each stored secret carries the set of groups that contributed to it.

    history(full handshake)   = {group}
    history(resumed session)  = history(PSK) + {fresh group, if any}
    history(0-RTT data)       = history(PSK)
    history(new ticket)       = history(session that issued it)
    acceptable(h)             = some member of h is approved under the CURRENT policy

- Missing or unrecognised history is not acceptable.
- Store the contributors, not a verdict. A verdict cannot be re-evaluated when a later policy withdraws something else.
- A new ticket's history is recomputed, never copied from the ticket that was presented.

## Expected outcome per use
| Use | Ticket A | Ticket B |
|---|---|---|
| psk_ke (no fresh exchange) | Refuse; full handshake | Accept |
| psk_dhe_ke, fresh group approved | Accept; session and new tickets acceptable | Accept |
| psk_dhe_ke, fresh group withdrawn | Refuse; full handshake over an approved group | Accept; new tickets acceptable |
| 0-RTT | Client must not send; server must not accept | Accept |
| Stricter policy: no reuse of withdrawn origin | Refuse every use | Accept |

## Who decides, and with what
- Server: the ticket's history and the current approved set. In OpenSSL this is ticket application data; in Go, SessionState.Extra.
- Client: the same history beside its cached session. 0-RTT data leaves before the server can answer, so only the client can prevent that transmission. A server cannot protect a client that has not received the policy.
- Fallback: the client sends a key_share with its PSK (2.2), so the server can ignore the ticket and complete a full authenticated handshake in the same flight. An extra round trip occurs only when the group must change (HelloRetryRequest).
- If the fallback handshake cannot use an approved group, discarding tickets achieves nothing; the connection must be refused or the policy is not being met.

## Limits of the stricter policy
Refusing every reuse of ticket A is justified if PSK_A may be recoverable while it is still accepted. For a hybrid origin, withdrawing one component does not by itself establish that. The seven-day limit applies to one ticket; a chain of renewed tickets can outlive it unless the total lifetime is bounded (4.7.1).

## Predictions, and what was measured
1. psk_dhe_ke without 0-RTT: changing the group list is enough. Confirmed (case HA).
2. History matters for psk_ke, 0-RTT and the stricter policy. Confirmed (cases HC, HB2, HD).
3. Invalidating all tickets accepts nothing prohibited and preserves nothing. Confirmed for acceptance; it does not stop stale clients sending 0-RTT data (HB2).
