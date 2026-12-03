#!/bin/bash
set -eu
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ART="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO="$(cd "$ART/.." && pwd)"
RAW="$ART/raw/2026-12-03"
mkdir -p "$RAW"
cd "$REPO"
export RAYON_NUM_THREADS=20
export CARGO_TERM_COLOR=never

exec > >(tee -a "$RAW/driver.log") 2>&1

echo "start $(date -Iseconds)"
echo "commit $(git rev-parse HEAD)"
echo "branch $(git status -sb)"
echo "RAYON_NUM_THREADS=$RAYON_NUM_THREADS"
echo "nproc $(nproc)"
sha256sum Cargo.lock

echo "===== build ====="
cargo build --release --locked -p uss-khvc
echo "build_exit $?"
sha256sum target/release/bench target/release/fairbench target/release/rlwrbench \
  > "$ART/manifests/binaries-2026-12-03.sha256"

sample_threads() {
  local pid="$1"
  local out="$2"
  echo "timestamp threads" > "$out"
  local max=0
  while kill -0 "$pid" 2>/dev/null; do
    if [ -r "/proc/$pid/status" ]; then
      local thr
      thr=$(awk '/^Threads:/{print $2}' "/proc/$pid/status")
      echo "$(date -Iseconds) $thr" >> "$out"
      if [ "${thr:-0}" -gt "$max" ]; then
        max=$thr
      fi
    fi
    sleep 1
  done
  echo "max_threads $max" >> "$out"
}

run_one() {
  local name="$1"
  shift
  echo "===== $name $(date -Iseconds) ====="
  printf 'command'
  printf ' %q' "$@"
  printf '\n'
  "$@" > "$RAW/$name.stdout" 2> "$RAW/$name.stderr" &
  local pid=$!
  sample_threads "$pid" "$RAW/$name.threads" &
  local spid=$!
  local ec=0
  wait "$pid" || ec=$?
  wait "$spid" || true
  echo "$name exit $ec"
  if [ "$ec" -ne 0 ]; then
    echo "FAILED $name"
    exit "$ec"
  fi
}

echo "===== test ====="
run_one cargo-test cargo test --release --locked -p uss-khvc -- --test-threads=20

export USS_ITER_CSV="$RAW/fair_ue_iters.csv"
run_one fairbench "$PWD/target/release/fairbench"
cp "$RAW/fairbench.stdout" "$RAW/fair_ue.csv"
unset USS_ITER_CSV

export USS_ITER_CSV="$RAW/rlwr_ue_iters.csv"
export USS_SUMMARY_CSV="$RAW/rlwr_ue.csv"
run_one rlwrbench "$PWD/target/release/rlwrbench"
unset USS_ITER_CSV USS_SUMMARY_CSV

run_one hvc "$PWD/target/release/bench" --suite hvc --out "$RAW/hvc.csv"
# The paper's UE tables come from fairbench. bench --suite ue repeats that
# comparison as single runs, including a 1 MiB ReCrypt path that took about
# 38 minutes on 2026-12-01 and is not a paper cell. It is not repeated here.
run_one uss "$PWD/target/release/bench" --suite uss --out "$RAW/uss.csv"

echo "done $(date -Iseconds)"
echo "===== checksums ====="
sha256sum "$RAW"/* > "$ART/manifests/raw-2026-12-03.sha256"
