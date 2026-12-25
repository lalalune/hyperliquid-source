#!/bin/bash
set -eu
p=research/work-items/RE-010-node115-rpc-store-fifo
# Preserve the exact baseline recipe, varying only partition count and output path.
sed 's/codegen-units=16/codegen-units=2/;s,i3922/block,i3922/tree,g' "$p/rpc-block-release/build.sh" | bash -e
