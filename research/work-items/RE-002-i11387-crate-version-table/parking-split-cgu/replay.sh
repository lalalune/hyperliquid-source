#!/bin/bash
set -eu
q=$(dirname "$0")
python3 -B "$q/compare.py" "$1" "$2"
python3 -B "$q/../parking-table-allocator/compare.py" "$2"
python3 -B "$q/../parking-constructor-cgu/compare.py" "$2"
