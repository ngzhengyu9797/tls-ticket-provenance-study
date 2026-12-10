Timeline in seconds: first snapshot valid 0 to 3600; withdrawal at the authority at 1000; late refresh at 4000; 174 scheduled requests of 512 bytes per row (6 clients, 29 send times).
"Unsent" = the handshake completed but no application bytes were written in that attempt. Each request is a new process; nothing is retried.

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

## Part 2: ticket history (check) against policy only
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

## Part 3: clock advances during the handshake (decision at 3599, snapshot expires at 3600)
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
