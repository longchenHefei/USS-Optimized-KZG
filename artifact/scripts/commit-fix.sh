#!/bin/bash
set -eu
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO"
git add impl/src/bin/rlwrbench.rs
git commit -m "Fix the Ring-LWR summary path after it became a string."
git rev-parse HEAD
