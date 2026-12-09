# Clean-environment reproduction

| Item | Value |
|---|---|
| Commit reproduced | `c4817e6f4c2362c69fa64f6626518a83e0927999` (fresh `git clone`) |
| Environment | new `ubuntu:22.04` container with no study dependencies; same host as the reference run |
| Packages installed | `git gcc g++ make perl cmake ninja-build python3 ca-certificates curl` (gcc 11.4.0, cmake 3.22.1, Python 3.10.12) |
| Built by `harness/build.sh` | OpenSSL `openssl-3.5.10`, liboqs `d6f82bfb3b3b3e15e8f981045186565eeda386d7`, oqs-provider `976b509599a3051910881a82269281aff32061be` |

Commands, as in the README except for the output directory, which was changed so the reference logs stayed untouched:

```sh
cd harness
./build.sh
python3 matrix.py 1000 ../results_repro
python3 check.py ../results_repro
```

Result:

- All 27 configurations completed with 0 failed connections.
- `check.py`: `mismatches: 0`.
- Every decision count in `results_repro/checked.json` equals the committed `results/checked.json` (all fields except the timing fields `p50`, `p95`, `cpu`, `sp50`, `sp95`, `scpu`, which were not compared).
- Go check, in a second new `ubuntu:22.04` container with Go 1.27.5 from go.dev: output identical to `results/go_1.27.5_two_tickets.txt`.

Limits: the container shares the reference run's host, kernel and CPU, so this does not test a different machine or architecture.
`g++` was installed without checking whether the build needs it. The reproduction logs are not committed.
