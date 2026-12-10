# Client check for 0-RTT after a group is withdrawn

Status: one machine, one run, loopback, OpenSSL 3.5.10. Research code, not hardened. Counters are policy classifications, not attacks.
Builds on [TWO_TICKETS.md](TWO_TICKETS.md): 0-RTT data is protected by the ticket's secret only, and only the client can stop it leaving.

## Questions
1. After a key-exchange group is withdrawn, how long can a client that missed the update keep sending 0-RTT data under the old
   policy, and how much permitted 0-RTT does it keep?
2. How much does per-ticket group history buy beyond giving the client the same expiring policy?

## The check (`harness/edpolicy.h`, used by `harness/edclient.c`)
- Policy snapshot: version, issue time, absolute expiry, approved groups, Ed25519 signature by a pinned authority key.
- Before `SSL_write_early_data`: send only if the stored snapshot is current by the client's clock **and** the ticket's
  recorded history contains an approved group. Missing history fails closed.
- Expiry comes only from the signed snapshot. Ticket renewal writes the ticket and its metadata, never the policy.
- Persisted across restart: ticket, ticket history, snapshot, highest accepted version. An older or altered snapshot is refused.
- If the check fails the request is deferred. After the handshake the clock is **read again** and the request is released only
  if the snapshot is still current and the connection (ticket history plus fresh group) has an approved contributor.
  If the policy is current but the connection does not qualify, the client reconnects with a full handshake over approved
  groups only.
- **Unsent.** If the policy is not current, the handshake still completes and the ticket is renewed, but no application bytes
  are written in that attempt. The harness starts a new process per request and retries nothing, so an unsent attempt says
  nothing about later delivery of that request.
- A client with a snapshot offers only groups that snapshot approves (the last known list if the snapshot has expired).

## Comparison client: policy only (`policyonly`)
Same signed snapshots, expiry, margin, approved-group handling and unsent rule. No per-ticket group history. Each ticket
chain is tagged with the approved-group list in force when the chain began. When the list changes, or the tag is missing,
the ticket is retired and replaced through a full handshake over approved groups. A reissued snapshot with the same list
does not retire tickets.

## Setup
- Reproduce: `cd harness && ./build.sh && python3 edrun.py ../results/early_data`
- Groups: A = `X25519MLKEM768` (withdrawn), B = `x448_hqc3`. Six clients: two per group, plus one per group whose ticket
  metadata is deleted at 700 s. 29 send times (every 200 s from 100 to 5300, plus 3599 and 3600), 512-byte request each:
  174 scheduled requests per row.
- Clock: the client's clock is an argument (controllable). TLS itself runs in real time, so ticket lifetimes are not exercised.
- Authority: snapshot 1 valid 0 to 3600 (A, B); withdrawal of A at 1000 (snapshot 2); snapshot 3 issued at 4000.
- Lagging server: stock OpenSSL, early data on, keeps negotiating both groups and accepts everything.
- Switching server: the same, but negotiates B only from the withdrawal onward.
- Modes in part 1: stock (early data whenever the ticket allows), off, age cap (no early data once the ticket chain is
  3600 s old, age carried across renewals, then a full handshake starts a new chain), check.
- Ground truth: `edrun.py` rebuilds each ticket's history from the observed handshakes and classifies every early-data
  flight against the policy in force at the authority at the true send time.
- Scenarios: prompt = update applied before the next send; missed = no update until 4000 (applied at the 4100 send);
  restart = no update ever, tickets renewed throughout.

## Part 1: four client modes, lagging server
| Scenario | Mode | Prohibited early-data bytes sent | Of those, accepted by server | Last prohibited send (s) | Eligible connections that kept 0-RTT | Extra round trips for delivered requests (total) | Attempts left unsent |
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

- missed: early-data bytes sent from expiry until refresh: 0; tickets renewed in attempts left unsent: 18; first cohort-B 0-RTT after the refresh: 4100
- restart: early-data bytes sent from expiry until refresh: 0; tickets renewed in attempts left unsent: 60; first cohort-B 0-RTT after the refresh: None
- missed, clock 120 s slow: early-data bytes sent from expiry until refresh: 0; tickets renewed in attempts left unsent: 12; first cohort-B 0-RTT after the refresh: 4300
- missed, clock 120 s slow, margin 120: early-data bytes sent from expiry until refresh: 0; tickets renewed in attempts left unsent: 24; first cohort-B 0-RTT after the refresh: 4300

- Eligible: the client holds a ticket whose true history has a group approved at the authority at send time. The denominator
  differs by mode because the modes produce different tickets.
- Extra round trips: 0 when the request is accepted as early data, 1 per handshake flight otherwise (2 with a
  HelloRetryRequest); unsent attempts are not counted.

Reading:
- **Stale window.** Assumption: the client's clock is at most e seconds behind the authority's. A client holding a snapshot
  that expires at E can send prohibited early data during [W, E + e), where W is the withdrawal time; at most the snapshot
  lifetime plus e. Here W = 1000 and E = 3600, so 2600 s. Observed last prohibited send: 3599 (42 flights, 21,504 bytes).
  With a clock 120 s slow it was 3700 (bound 3720); a 120 s margin restored 3599.
- **From expiry onward.** Zero early-data bytes from 3600 until refresh, although tickets were renewed in every unsent attempt.
- **Age cap.** Not the same protection against a lagging server: at the cap the client does a full handshake, gets a new
  group-A ticket and continues, still sending prohibited data at 5300.
- **Slow clock side effect.** A fresh snapshot looks not yet valid, which left attempts unsent at 100 and 4100 in those two rows.

## Part 2: ticket history against policy only
| Scenario | Server | Client | Prohibited early bytes sent | Accepted | Permitted requests delivered in 0-RTT | Extra round trips for delivered requests | Attempts left unsent | First reconnect after refresh, A-origin | First reconnect after refresh, B-origin |
|---|---|---|---|---|---|---|---|---|---|
| prompt | lagging | check | 0 | 0 | 163 | 11 | 0 | 0 of 3 in 0-RTT, 3 round trips | 3 of 3 in 0-RTT, 0 round trips |
| prompt | lagging | policyonly | 0 | 0 | 160 | 14 | 0 | 0 of 3 in 0-RTT, 3 round trips | 0 of 3 in 0-RTT, 3 round trips |
| prompt | B-only at withdrawal | check | 0 | 0 | 163 | 11 | 0 | 0 of 3 in 0-RTT, 3 round trips | 3 of 3 in 0-RTT, 0 round trips |
| prompt | B-only at withdrawal | policyonly | 0 | 0 | 160 | 14 | 0 | 0 of 3 in 0-RTT, 3 round trips | 0 of 3 in 0-RTT, 3 round trips |
| missed | lagging | check | 21504 | 21504 | 103 | 11 | 18 | 0 of 3 in 0-RTT, 3 round trips | 3 of 3 in 0-RTT, 0 round trips |
| missed | lagging | policyonly | 21504 | 21504 | 100 | 14 | 18 | 0 of 3 in 0-RTT, 3 round trips | 0 of 3 in 0-RTT, 3 round trips |
| missed | B-only at withdrawal | check | 1536 | 0 | 106 | 92 | 18 | 3 of 3 in 0-RTT, 0 round trips | 3 of 3 in 0-RTT, 0 round trips |
| missed | B-only at withdrawal | policyonly | 1536 | 0 | 100 | 98 | 18 | 0 of 3 in 0-RTT, 3 round trips | 0 of 3 in 0-RTT, 3 round trips |

Reading:
- **Prohibited sends are bounded equally.** Both clients sent the same prohibited bytes in every pairing, and left the same
  18 attempts unsent in the missed-update rows.
- **What history buys.** Against the lagging server: 3 requests, one per B-origin client, at the first reconnect after the
  policy change (163 against 160 permitted 0-RTT requests; 11 against 14 extra round trips). Against the switching server
  with a missed update: 6, because the A-origin clients had already been moved to B by the server and their new tickets
  were also kept.
- So the gain is one round trip per still-eligible ticket per change of the approved list, not a continuing saving.
- **Switching server, missed update.** Each A-origin client sent one prohibited flight (512 bytes), which the server did not
  accept. The high round-trip totals come from stale clients still leading with group A: every request before expiry cost a
  HelloRetryRequest and lost its early data. Both clients behave the same there.

## Part 3: clock passes the expiry during the handshake
| Client | Clock at release | Outcome | Reason | Server received a request |
|---|---|---|---|---|
| check | 3599 | 1rtt | no-ticket | yes |
| check | 3601 | unsent | policy-expired | no |
| policyonly | 3599 | 1rtt | no-ticket | yes |
| policyonly | 3601 | unsent | policy-expired | no |

- older snapshot refused after a newer one: 12 of 12 pass
- altered snapshot refused: 12 of 12 pass
- boundary check advance 0: 1 of 1 pass
- boundary check advance 2: 1 of 1 pass
- boundary policyonly advance 0: 1 of 1 pass
- boundary policyonly advance 2: 1 of 1 pass

## Not covered
- CPU cost of the extra full handshakes in the policy-only client (round trips only).
- More than one policy change, or a mix with more eligible tickets; the gain scales with both.
- Delivery of unsent requests after refresh; policy distribution (snapshots are local fixture files).
- Real ticket lifetimes, concurrent use of one state directory, a fast client clock, loss of the state directory.
