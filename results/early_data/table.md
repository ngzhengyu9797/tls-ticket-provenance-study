Timeline in seconds: first snapshot valid 0 to 3600; withdrawal at the authority at 1000; late refresh at 4000; 174 requests of 512 bytes per run (6 clients, 29 send times).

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

- missed: early-data bytes sent from expiry until refresh: 0; tickets renewed while the request was held: 18; first cohort-B 0-RTT after the refresh: 4100
- restart: early-data bytes sent from expiry until refresh: 0; tickets renewed while the request was held: 60; first cohort-B 0-RTT after the refresh: None
- missed, clock 120 s slow: early-data bytes sent from expiry until refresh: 0; tickets renewed while the request was held: 12; first cohort-B 0-RTT after the refresh: 4300
- missed, clock 120 s slow, margin 120: early-data bytes sent from expiry until refresh: 0; tickets renewed while the request was held: 24; first cohort-B 0-RTT after the refresh: 4300
- older snapshot refused after a newer one: yes
- altered snapshot refused: yes
