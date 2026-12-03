#!/bin/bash
set -eu
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ART="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO="$(cd "$ART/.." && pwd)"
ESTIMATOR_ROOT="${ESTIMATOR_ROOT:-$REPO/../lattice-estimator}"
mkdir -p "$ART/manifests" "$ART/raw/2026-12-01" "$ART/scripts"
cd "$REPO"

{
  echo "collected_at=$(date -Iseconds)"
  echo "hostname=$(hostname)"
  echo
  echo "===== uname ====="
  uname -a
  echo
  echo "===== os-release ====="
  cat /etc/os-release
  echo
  echo "===== rustc ====="
  rustc --version --verbose
  echo
  echo "===== cargo ====="
  cargo --version --verbose
  echo
  echo "===== lscpu ====="
  lscpu
  echo
  echo "===== free ====="
  free -h
  echo
  echo "===== nproc ====="
  nproc
  echo
  echo "===== cpufreq ====="
  if [ -r /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor ]; then
    echo "governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
    echo "cpu0_freq=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq)"
  else
    echo "cpufreq_unavailable_in_wsl"
  fi
  echo
  echo "===== thread_env ====="
  echo "RAYON_NUM_THREADS=${RAYON_NUM_THREADS-<unset>}"
  echo "OMP_NUM_THREADS=${OMP_NUM_THREADS-<unset>}"
  echo "OPENBLAS_NUM_THREADS=${OPENBLAS_NUM_THREADS-<unset>}"
  echo
  echo "===== wslconfig ====="
  if [ -n "${WSLCONFIG:-}" ] && [ -f "$WSLCONFIG" ]; then
    cat "$WSLCONFIG"
  else
    echo "NOT_PROVIDED (set WSLCONFIG to include it)"
  fi
  echo
  echo "===== windows ====="
  cmd.exe /c ver
  wsl.exe --version || true
  echo
  echo "===== sage ====="
  sage --version || true
  echo
  echo "===== ntl ====="
  sage -c 'print(sage.libs.ntl.all)' >/dev/null 2>&1 || true
  dpkg -l | awk '/libntl|ntl/ {print}'
  echo
  echo "===== lattice-estimator ====="
  if [ -d "$ESTIMATOR_ROOT/.git" ]; then
    git -C "$ESTIMATOR_ROOT" rev-parse HEAD
    git -C "$ESTIMATOR_ROOT" status -sb
    git -C "$ESTIMATOR_ROOT" log -1 --format='%H %ci %s'
  else
    echo "NOT_PROVIDED (set ESTIMATOR_ROOT to the checkout)"
  fi
  echo
  echo "===== arkworks features ====="
  awk '/^ark-|^rayon/{print}' impl/Cargo.toml
  echo
  echo "===== git identity ====="
  git config --global --get user.name || echo "NO_GLOBAL_NAME"
  git config --global --get user.email || echo "NO_GLOBAL_EMAIL"
} > "$ART/manifests/environment.txt"

sha256sum \
  target/release/bench \
  target/release/fairbench \
  target/release/rlwrbench \
  > "$ART/manifests/binaries-2026-12-01.sha256"

find impl experiments -type f \
  ! -path '*/target/*' \
  ! -path '*/results_paper_m5/*' \
  -print0 | sort -z | xargs -0 sha256sum \
  > "$ART/manifests/source-before-instrumentation.sha256"

cp -a experiments/results/wsl/hvc.csv \
      experiments/results/wsl/fair_ue.csv \
      experiments/results/wsl/rlwr_ue.csv \
      experiments/results/wsl/ue.csv \
      experiments/results/wsl/uss.csv \
      experiments/results/wsl/uss_smoke.csv \
      experiments/results/wsl/run.log \
      "$ART/raw/2026-12-01/"
sha256sum "$ART/raw/2026-12-01/"* > "$ART/manifests/raw-2026-12-01.sha256"
echo SNAPSHOT_OK
