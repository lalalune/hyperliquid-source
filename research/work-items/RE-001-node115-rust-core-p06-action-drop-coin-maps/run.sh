#!/bin/bash
# run.sh PREFIX DEPS: the configuration and two controls.
set -euo pipefail
p=$(dirname "$0")
bash "$p/build.sh" "$1coin-maps" "$2" 6
bash "$p/build.sh" "$1control-set-iter" "$2" 6 control_set_iter
bash "$p/build.sh" "$1control-r" "$2" 6 control_r
