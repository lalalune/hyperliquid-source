#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
for tool in git python3 rg gpg rustup git-lfs; do
  command -v "$tool" >/dev/null || { echo "Missing prerequisite: $tool" >&2; exit 1; }
done
python3 -c 'import sys; assert sys.version_info >= (3,11), "Python 3.11+ required"'
git lfs version
git lfs install --local
git submodule update --init --recursive
git lfs pull
rustup toolchain install 1.94.1 --profile minimal --component rustfmt,clippy --no-self-update
rustup toolchain install 1.95.0 --profile minimal --component rustfmt,clippy --no-self-update
python3 tools/artifacts.py verify
# The packages .github/workflows/verify.yml installs. The Makefile uses .venv when it exists.
# --clear: re-running setup must not reuse a stale venv. Without it a venv
# left by an older Python keeps its interpreter (setup fails outright when
# that interpreter was removed) and packages dropped from the pins below
# stay installed. .venv is setup-owned and gitignored.
python3 -m venv --clear .venv
.venv/bin/python3 -m pip install capstone==5.0.7 pyelftools==0.33 pytest==8.4.1 numpy==2.3.5
