#!/usr/bin/env bash
set -euo pipefail
# No arguments are spelled: an unknown/extra argument (e.g. a mistyped
# flag) must refuse instead of silently running the full setup, which
# installs toolchains and packages.
if [ "$#" -ne 0 ]; then
  echo "usage: $0" >&2
  exit 2
fi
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
python3 -m venv .venv
.venv/bin/python3 -m pip install capstone==5.0.7 pyelftools==0.33 pytest==8.4.1 numpy==2.3.5
