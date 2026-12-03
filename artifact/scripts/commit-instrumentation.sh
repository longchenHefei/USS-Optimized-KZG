#!/bin/bash
set -eu
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO"
git add impl/src/bin/bench.rs impl/src/bin/fairbench.rs impl/src/bin/rlwrbench.rs
git commit -m "Record per-iteration UE samples and the requested thread count."
git rev-parse HEAD
