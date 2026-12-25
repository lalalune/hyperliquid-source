#!/bin/bash
# variants.sh: the writer variants v2..v5 of tsw.sh (log: tsw-v2-v5.log), from the repository root.
# v2 codegen-units = 1, v3 lto = "fat", v4 no to_vec/to_vec_named instances, v5 hand-written Serialize for TrailingStopOrder.
p=research/work-items/RE-008-fam-a-order-decoders/lane-a
run() { echo "=== $1"; "$p/tsw.sh" "$1" "$2" 2>&1 | grep -A3 "0x2d38310\|0x260dfe0"; }
run v2 'c=c.replace("codegen-units = 16","codegen-units = 1"); assert "codegen-units = 1\n" in c'
run v3 'c=c.replace("lto = \"thin\"","lto = \"fat\""); assert "fat" in c'
run v4 's=s.replace("    let _ = std::hint::black_box(rmp_serde::to_vec(v));\n    let _ = std::hint::black_box(rmp_serde::to_vec_named(v));\n","")'
run v5 "$(cat "$p/v5.edit")"
