#!/usr/bin/env bash
set -euo pipefail
for tool in git python3 rg gpg rustup git-lfs; do
  command -v "$tool" >/dev/null || { echo "Missing prerequisite: $tool" >&2; exit 1; }
done
python3 -c 'import sys; assert sys.version_info >= (3,11), "Python 3.11+ required"'
# Resolve symlinks: invoked through a link elsewhere, dirname "$0" is the
# link's directory, and the git/rustup/venv steps below would run there.
cd "$(dirname "$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$0")")/.."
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
