#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY (runs the harness build of the SeqMap JSON visitor packet)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
exec bash "$here/../RE-001-node115-foundation-seqmap-json-visitors/build.sh" "$1"
