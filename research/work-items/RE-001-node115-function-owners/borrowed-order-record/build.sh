#!/usr/bin/env bash
set -euo pipefail
# Keep the original record, vendored dependencies and release recipe.
# Instantiate serde with a borrowed vector for the sibling collector.
sed '/^cd "\$out"/i sed -i "s/Serializer<Vec<u8>>/Serializer<\\&\x27static mut Vec<u8>>/" "$out/src/lib.rs"' \
  research/work-items/RE-001-node115-function-owners/direct-order-record/build.sh |
  bash -s -- "$@"
