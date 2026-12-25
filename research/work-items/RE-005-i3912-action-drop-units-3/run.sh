#!/bin/bash
# run.sh PREFIX DEPS: the configuration and two controls.
set -euo pipefail
p=$(dirname "$0")
bash "$p/build.sh" "$1maps" "$2" 6
bash "$p/build.sh" "$1control-signatures" "$2" 6 no_signatures
bash "$p/build.sh" "$1control-coin-maps" "$2" 6 no_coin_maps
