# Client check for 0-RTT after a group is withdrawn

Status: one machine, one run, loopback, OpenSSL 3.5.10. Research code, not hardened. Counters are policy classifications, not attacks.
Builds on [TWO_TICKETS.md](TWO_TICKETS.md): 0-RTT data is protected by the ticket's secret only, and only the client can stop it leaving.

## Question
After a key-exchange group is withdrawn, how long can a client that missed the update keep sending 0-RTT data under the old
policy, and how much permitted 0-RTT does it keep?

## The check (`harness/edpolicy.h`, used by `harness/edclient.c`)
- Policy snapshot: version, issue time, absolute expiry, approved groups, Ed25519 signature by a pinned authority key.
- Before `SSL_write_early_data`: send only if the stored snapshot is current by the client's clock **and** the ticket's
  recorded history contains an approved group. Missing history fails closed.
- Expiry comes only from the signed snapshot. Ticket renewal writes the ticket and its history, never the policy.
- Persisted across restart: ticket, ticket history, snapshot, highest accepted version. An older or altered snapshot is refused.
- If the check fails the request is deferred. After the handshake it is released only if the snapshot is current and the
  connection (ticket history plus fresh group) has an approved contributor. If the policy is current but the connection does
  not qualify, the client reconnects with a full handshake over approved groups only. If the policy is not current, the
  request is held; the handshake still completes and the ticket is renewed.
- A client with a snapshot offers only groups that snapshot approves.

## Setup
- Reproduce: `cd harness && ./build.sh && python3 edrun.py ../results/early_data`
- Groups: A = `X25519MLKEM768` (withdrawn), B = `x448_hqc3`. Six clients: two per group, plus one per group whose ticket
  history is deleted at 700 s. 29 send times (every 200 s from 100 to 5300, plus 3599 and 3600), 512-byte request each.
- Clock: the client's clock is an argument (controllable). TLS itself runs in real time, so ticket lifetimes are not exercised.
- Every request is a new process, so all state is reloaded from disk each time.
- Authority: snapshot 1 valid 0 to 3600 (A, B); withdrawal of A at 1000 (snapshot 2); snapshot 3 issued at 4000.
- Server: stock OpenSSL, early data on, **keeps negotiating both groups** and accepts everything. The client is the only gate.
- Modes: stock (early data whenever the ticket allows), off, age cap (no early data once the ticket chain is 3600 s old, age
  carried across renewals, then a full handshake starts a new chain), check.
- Ground truth: `edrun.py` rebuilds each ticket's history from the observed handshakes and classifies every early-data
  flight against the policy in force at the authority at the true send time.

## Results (`results/early_data/table.md`, 174 requests per run)
| Scenario | Mode | Prohibited early-data bytes sent | Of those, accepted by server | Last prohibited send (s) | Eligible connections that kept 0-RTT | Extra round trips before the request (total) | Requests held |
|---|---|---|---|---|---|---|---|
| control | stock | 0 | 0 | - | 168/168 | 6 | 0 |
| control | off | 0 | 0 | - | 0/168 | 174 | 0 |
| control | agecap | 0 | 0 | - | 162/168 | 12 | 0 |
| control | check | 0 | 0 | - | 166/168 | 8 | 0 |
| prompt | stock | 36864 | 36864 | 5300 | 96/96 | 6 | 0 |
| prompt | off | 0 | 0 | - | 0/96 | 174 | 0 |
| prompt | agecap | 35328 | 35328 | 5300 | 93/96 | 12 | 0 |
| prompt | check | 0 | 0 | - | 163/165 | 11 | 0 |
| missed | stock | 36864 | 36864 | 5300 | 96/96 | 6 | 0 |
| missed | off | 0 | 0 | - | 0/96 | 174 | 0 |
| missed | agecap | 35328 | 35328 | 5300 | 93/96 | 12 | 0 |
| missed | check | 21504 | 21504 | 3599 | 103/114 | 11 | 18 |
| restart | stock | 36864 | 36864 | 5300 | 96/96 | 6 | 0 |
| restart | off | 0 | 0 | - | 0/96 | 174 | 0 |
| restart | agecap | 35328 | 35328 | 5300 | 93/96 | 12 | 0 |
| restart | check | 21504 | 21504 | 3599 | 64/96 | 8 | 60 |
| missed, clock 120 s slow | check | 24576 | 24576 | 3700 | 106/114 | 2 | 18 |
| missed, clock 120 s slow, margin 120 | check | 21504 | 21504 | 3599 | 100/114 | 2 | 30 |

Column definitions:
- Eligible: the client holds a ticket whose true history has a group approved at the authority at send time. The denominator
  differs by mode because the modes produce different tickets (under the check, a group-A client moves to B after the update).
- Extra round trips: 0 when the request is accepted as early data, 1 per handshake otherwise; held requests are not counted.
- Held: the handshake completed but the request was not sent, because the client had no current policy.
- Scenarios: prompt = update applied before the next send; missed = no update until 4000; restart = no update ever, tickets
  renewed throughout.

## Reading
- **Stale window.** Assumption: the client's clock is at most e seconds behind the authority's. A client holding a snapshot
  that expires at E can send prohibited early data during [W, E + e), where W is the withdrawal time; at most the snapshot
  lifetime plus e. Here W = 1000 and E = 3600, so 2600 s. Observed last prohibited send: 3599 (42 flights, 21,504 bytes).
  With a clock 120 s slow it was 3700 (bound 3720); a 120 s margin restored 3599.
- **From expiry onward.** Zero early-data bytes from 3600 until refresh in both missed and restart, although tickets were
  renewed 18 and 60 times in that period. Renewal did not extend the policy.
- **After refresh.** Group-B tickets resumed 0-RTT at the first send after the update (4100). Group-A clients paid one
  1-RTT connection over B and then resumed 0-RTT, because the new ticket's history includes B.
- **Age cap.** It does not give the same protection here. It knows nothing about groups, so once a chain reaches the cap
  the client does a full handshake, gets a new group-A ticket from the lagging server, and continues: 35,328 prohibited
  bytes against 36,864 for stock, still being sent at 5300.
- **Cost of the check.** Requests are held while the client has no current policy (18 in missed, 60 in restart), and a
  ticket with missing history costs one 1-RTT connection (2 per run).
- **Slow clock side effect.** A slow clock also makes a fresh snapshot look not yet valid: those runs held requests at 100
  and 4100 for that reason.

## Not covered
- A server that drops group A at the withdrawal. The earlier study (README, case HB2) suggests a stale client then sends
  about one prohibited flight per ticket in any mode; not rerun in this workload.
- Policy delivery. Snapshots are local fixture files; nothing here distributes or fetches them.
- Real ticket lifetimes, concurrent use of one state directory, a fast client clock, loss of the state directory.
- Whether holding requests is acceptable is an application decision; releasing them under an expired policy would be a
  different rule.
