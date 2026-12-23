#!/bin/sh
# Build the RE-002-i11389-revm-foldhash-journal harness into a new directory: sh build.sh OUT
set -eu
exec sh "$(dirname "$0")/../RE-002-i11389-revm-foldhash-journal/build.sh" "$1"
