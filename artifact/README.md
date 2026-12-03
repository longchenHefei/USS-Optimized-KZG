# 2026-12-03 实验交付

论文表格使用的计时、字节和格基估计都来自这一目录里的原始输出。`scripts/derive_tables.py` 从原始记录重算中位数，并核对论文里打印的精度。派生表不能手改。

## 代码版本

Rust 实验在 WSL Ubuntu 22.04 上运行，分支为 `master`；本仓库根目录包含对应源码。

- `7e19d5dab7c937b9de0089cb107f74b385fe5926`：固定 2026-12-01 测量所用的源码。该提交当时还不存在，不能当作 12 月 1 日现场的 commit。
- `dfe6587c73f3717767ea69672bc50de0f22c29e7`：让 `fairbench` 和 `rlwrbench` 写出每次迭代，并在启动时打印线程数。
- `a8851bc38818d12ce1f0c0d3b3149315f4811d4c`：本次重跑实际使用的提交。工作区在运行前是干净的。

根目录 `Cargo.lock` 的 SHA-256 是 `556ff9364560d30f1054f28cd66c2c3d0bbaee91e6dd44d01c70ae2e9ec1d95f`。构建命令是 `cargo build --release --locked -p uss-khvc`，release profile 使用 thin LTO 和 `codegen-units=1`。

`lattice-estimator` 的 HEAD 是 `352ddaf4a288a0543f5d9eb588d2f89c7acec463`。工作区有一处本地修改：`estimator/reduction.py` 把 ADPS16 量子常数从 0.2650 改成 0.2570。经典常数 0.2920 和默认 MATZOV 模型没有改。补丁在 `manifests/lattice-estimator-reduction.diff`。估计脚本拒绝 `arora-gb`、`bkw` 和 `bdd_mitm_hybrid`，`jobs=1`。

## 环境与线程

环境命令的原始输出在 `manifests/environment.txt`。机器是 12th Gen Intel Core i7-12700，WSL 看到 20 个硬件线程和 31 GiB 内存。`rustc` 是 1.100.1（2026-11-25），SageMath 是 9.5，NTL 是 11.5.1。没有 `.wslconfig`。WSL 里读不到 `cpufreq`。这次没有记录电源状态，也没有使用 `taskset` 或 `numactl`。

Rust 重跑导出了 `RAYON_NUM_THREADS=20`。`ark-ec`、`ark-ff`、`ark-poly` 启用了 `parallel`。进程采样见各 `*.threads` 文件：

| 进程 | 观察到的最大 OS 线程 |
| --- | --- |
| `bench --suite hvc` | 21 |
| `bench --suite uss` | 21 |
| `fairbench` | 1 |
| `rlwrbench` | 1 |
| `cargo test --test-threads=20` | 6 |

`n < 1024` 走 naive all-open，`n >= 1024` 走 FK20。`rlwrbench` 启动时打印 `ring_lwr_ntt=single_threaded`。头部计时和格基估计都设置 `OMP_NUM_THREADS=1`。

## 原始记录怎么对应论文

- `raw/2026-12-03/hvc.csv`、`uss.csv`：单次运行。论文中的 HVC、FileUp 和 USS 计时来自这里，不是中位数。
- `fair_ue_iters.csv`、`rlwr_ue_iters.csv`：计入中位数的每一次迭代。warmup 没有写入这两个文件。汇总 CSV 只是程序自己打印的结果，脚本会用迭代重新计算并核对。
- `rlwrbench.stdout`：噪声观测。64 个块在 64 次和 128 次更新后的最大绝对误差是 42 和 78。这是一次平均情形观察，不是 `t <= 127` 的最坏界。
- `hdr_time.log`：130 次预生成的负循环乘法，三次运行，采样不计入计时。这是操作计数的计时，不是 Rust 加速比。
- `lattice-estimate.log`：格基攻击的代价估计。它不是定理的优势上界。coded-BKW 和 MITM hybrid 被拒绝，没有结果。
- `n=16384` 的 CF-HVC CRS `12.9 GB` 是把实测的 `n=1024` CRS 乘以 `16^2`，没有生成那份 CRS。
- `bench --suite ue` 没有重跑。`raw/2026-12-01/ue.csv` 是另一套单次运行，不能填论文的 UE 表。
- 第 128 次更新前的 Rev-all 加重新 Store 没有运行。

`cargo test --release --locked` 的库测试是 24 项通过、0 项失败，用时 117.16 秒。功能测试不作为安全证明。

12 月 1 日的二进制哈希在 `manifests/binaries-2026-12-01.sha256`，重跑前已经记录。12 月 3 日的新二进制哈希在 `manifests/binaries-2026-12-03.sha256`。12 月 1 日的 CSV 和 `run.log` 只作归档，不能拆成逐次迭代。

## 复现

在仓库根目录：

```bash
export RAYON_NUM_THREADS=20
cargo build --release --locked -p uss-khvc
cargo test --release --locked -p uss-khvc -- --test-threads=20
```

计时程序直接运行 `target/release` 下的 `fairbench`、`rlwrbench` 和 `bench`。完整命令、环境变量和线程采样在 `scripts/run-rust.sh`。头部计时和格基估计分别是 `scripts/hdr_time.sage`、`scripts/uss_estimate.sage`。核对论文数字：

```bash
python artifact/scripts/derive_tables.py
```

脚本通过时，会写出 `derived/cell-map.csv` 和 `manifests/checksums.sha256`。

复现脚本通过自身位置定位仓库，不再依赖原机器的绝对路径。外部 `lattice-estimator` 可通过 `ESTIMATOR_ROOT` 指定；如需重新采集 `.wslconfig`，可显式设置 `WSLCONFIG`。原始 stdout 仍保留运行时的主机名和本机路径，未为打包而改写。
