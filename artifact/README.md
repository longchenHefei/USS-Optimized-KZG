# Reproducibility Artifact

The timings, byte sizes, and lattice-cost estimates reported in the paper are obtained from the raw outputs stored in this directory. The script `scripts/derive_tables.py` recomputes medians from those records and checks them against the precision printed in the paper. Derived tables are generated output and must not be edited by hand.

## Source revisions

The Rust experiments were executed on WSL Ubuntu 22.04 from the `master` branch. The repository root contains the corresponding source tree.

- `7e19d5dab7c937b9de0089cb107f74b385fe5926` pins the source associated with the archived measurement under `raw/2026-12-01`. This commit did not exist when that measurement was taken, so it does not identify the revision present on the machine at that time.
- `dfe6587c73f3717767ea69672bc50de0f22c29e7` records every iteration of `fairbench` and `rlwrbench`, and prints the thread count at startup.
- `a8851bc38818d12ce1f0c0d3b3149315f4811d4c` is the revision used for the instrumented rerun. The working tree was clean before that run.

The SHA-256 digest of the root `Cargo.lock` is `556ff9364560d30f1054f28cd66c2c3d0bbaee91e6dd44d01c70ae2e9ec1d95f`. The build command is `cargo build --release --locked -p uss-khvc`. The release profile enables thin LTO and sets `codegen-units=1`.

The `lattice-estimator` checkout is at `352ddaf4a288a0543f5d9eb588d2f89c7acec463`. The working tree contains one local modification: in `estimator/reduction.py`, the ADPS16 quantum constant is changed from 0.2650 to 0.2570. The classical constant 0.2920 and the default MATZOV model are unchanged. The patch is stored in `manifests/lattice-estimator-reduction.diff`. The estimation script rejects `arora-gb`, `bkw`, and `bdd_mitm_hybrid`, and runs with `jobs=1`.

## Platform and parallelism

The raw output of the environment commands is preserved in `manifests/environment.txt`. The host processor is a 12th Gen Intel Core i7-12700. WSL reports 20 hardware threads and 31 GiB of memory. The toolchain is `rustc` 1.100.1, SageMath 9.5, and NTL 11.5.1. No `.wslconfig` was present. CPU-frequency information is not exposed inside WSL. Power state was not recorded, and neither `taskset` nor `numactl` was used.

The Rust rerun exports `RAYON_NUM_THREADS=20`. The features `parallel` are enabled for `ark-ec`, `ark-ff`, and `ark-poly`. Process samples are stored in the corresponding `*.threads` files.

| Process | Maximum observed OS threads |
| --- | --- |
| `bench --suite hvc` | 21 |
| `bench --suite uss` | 21 |
| `fairbench` | 1 |
| `rlwrbench` | 1 |
| `cargo test --test-threads=20` | 6 |

Parameters with `n < 1024` use the naive all-open procedure, and parameters with `n >= 1024` use FK20. At startup, `rlwrbench` prints `ring_lwr_ntt=single_threaded`. Header timings and lattice estimates both set `OMP_NUM_THREADS=1`.

## Correspondence with the paper

- `raw/2026-12-03/hvc.csv` and `uss.csv` are single runs. The HVC, FileUp, and USS timings in the paper are taken from these files, not from medians.
- `fair_ue_iters.csv` and `rlwr_ue_iters.csv` contain every iteration included in the median. Warm-up iterations are not written to either file. The summary CSVs are the values printed by the programs; the script recomputes them from the per-iteration records and checks the two against each other.
- `rlwrbench.stdout` records the noise observation. Over 64 blocks, the maximum absolute error after 64 and 128 updates is 42 and 78, respectively. This is an average-case observation, not a worst-case bound for `t <= 127`.
- `hdr_time.log` records 130 pregenerated negacyclic multiplications across three runs. Sampling is excluded from the timed region. The figure is an operation-count timing, not a Rust speedup.
- `lattice-estimate.log` reports estimated costs of lattice attacks. These costs are not advantage bounds for the theorems. Coded-BKW and the MITM hybrid attack were rejected and produced no result.
- The CF-HVC CRS size of 12.9 GB stated for `n = 16384` is the measured `n = 1024` CRS scaled by `16^2`. That larger CRS was not generated.
- `bench --suite ue` was not repeated. `raw/2026-12-01/ue.csv` is a separate single run and is not used to fill the UE table in the paper.
- `profile.csv` is a later profiled run of `bench --suite profile` with `RAYON_NUM_THREADS=20`. One one-hot opening at n=1024 is split into the target-slot interpolation and MSM and the closed-form updates of the other openings. One USS FileUp of a 4 KiB file in a 1024-file repository is split into old-record verification, body staging, the stub commitment, that MSM, the closed-form openings, and RISE re-encryption of all openings. Rev-all, re-Store, and a full verification are timed inside one local call for each repository size used in the USS table. The call does not include a network transfer, and its totals are not sums of the earlier single-run Store and Rev cells. The 299 ms opening cell remains the earlier unprofiled run; the profiled opening total is recorded separately.

`cargo test --release --locked` reports 24 library tests passed and 0 failed, in 117.16 seconds. These functional tests are not a security argument.

Binary digests for the archived measurement are recorded in `manifests/binaries-2026-12-01.sha256`, and were captured before the rerun. Digests for the rerun are recorded in `manifests/binaries-2026-12-03.sha256`. The CSV files and `run.log` from the archived measurement are retained only as an archive; they cannot be decomposed into per-iteration samples.

## Reproduction

From the repository root:

```bash
export RAYON_NUM_THREADS=20
cargo build --release --locked -p uss-khvc
cargo test --release --locked -p uss-khvc -- --test-threads=20
```

The timing programs are the `fairbench`, `rlwrbench`, and `bench` binaries under `target/release`. The complete commands, environment variables, and thread samples are given in `scripts/run-rust.sh`. Header timings and lattice estimates are produced by `scripts/hdr_time.sage` and `scripts/uss_estimate.sage`, respectively. The paper figures are checked by:

```bash
python artifact/scripts/derive_tables.py
```

On success, the script writes `derived/cell-map.csv` and `manifests/checksums.sha256`.

The reproduction scripts locate the repository from their own path and do not depend on absolute paths from the original machine. An external `lattice-estimator` checkout may be supplied through `ESTIMATOR_ROOT`. To collect `.wslconfig` again, set `WSLCONFIG` explicitly. The raw standard-output logs retain the hostname and local paths observed at runtime and were not rewritten for packaging.
