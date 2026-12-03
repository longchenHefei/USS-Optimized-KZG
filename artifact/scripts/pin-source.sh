#!/bin/bash
set -eu
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ART="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO="$(cd "$ART/.." && pwd)"
ESTIMATOR_ROOT="${ESTIMATOR_ROOT:-$REPO/../lattice-estimator}"
git -C "$ESTIMATOR_ROOT" diff -- estimator/reduction.py \
  > "$ART/manifests/lattice-estimator-reduction.diff"
cd "$REPO"
if [ ! -d .git ]; then
  git init
fi
git add -A
git status --short | head -n 50
git commit -m "Pin the source used for the 2026-12-01 WSL measurements."
git rev-parse HEAD
git status -sb
