#!/usr/bin/env bash
set -eu
base=research/work-items/RE-011-evm-eip2930-5b5faa0/build.sh
sed 's/codegen-units=16/codegen-units=10/
    /^rustc /i if [[ ${RECEIPT_MODE:-} = renamed ]]; then\n    sed -i "s/pub success: bool/pub succesX: bool/" "$out/src/evm.rs"\nfi' "$base" > "$2.sh"
RECEIPT_MODE=${3:-} bash "$2.sh" "$1" "$2"
