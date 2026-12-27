#!/bin/bash
# readers of this packet: the three feature sets of RE-002-node115-serde-family-b
for f in ${SETS:-rmp,content json,content second,content}; do CARGO_INCREMENTAL=0 RUSTFLAGS="-C symbol-mangling-version=v0" bash $P/hb.sh RE-001-node115-vaults-operand-content/readers/Cargo.toml ${U:-16} --features $f; done
