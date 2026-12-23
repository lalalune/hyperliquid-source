#!/bin/sh
# Disassemble the rest of distribute_funding (read only; capstone 5.0.7).
cd "$(dirname "$0")/../../.." || exit 1
python3 research/work-items/RE-008-node115-begin-block-distribute-funding/da.py 0x54aa129 0x54aa9e8
