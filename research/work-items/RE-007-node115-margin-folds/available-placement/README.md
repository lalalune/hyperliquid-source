# RE-007 #3916 — Available margin at 0x3beb700

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `078f97f14095ad493ccfa801b7f562c62b332456`. Static comparison of
the parent MIT harness's margin/src/available.rs against the entire ELF VA
[0x3beb700,0x3beb972). No captured execution.

## Reproduce

Run from repository root with Python 3.12.3, Capstone 5.0.7, GNU readelf
2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2). The locked parent harness
uses ThinLTO. Its source hashes are checked against ../records.json.

```bash
d=research/work-items/RE-007-node115-margin-folds
p=$d/available-placement
for out in work/riskfold{1,2}; do
  RUSTFLAGS="-C save-temps" cargo +1.95.0 build --locked --offline --release -j3 \
    --target-dir "$out" --manifest-path "$d/harness/Cargo.toml"
done
cargo +1.95.0 test --release --locked --offline -j2 --target-dir /tmp/risk23tests \
  --manifest-path "$d/harness/Cargo.toml"
python3 -B "$p/check.py" work/riskfold{1,2} > work/available.json
cmp work/available.json "$p/result.json"
```

## Evidence

Change types: non-ui

Test results: Six Rust tests passed, including missing assets, an invalid
position mode, oracle bounds and saturation. The replay also agrees using
the previous session’s two saved builds in `/tmp/risk23{a,b}` and with
`work/riskfold1 /tmp/risk23b` (one fresh build and one saved build).

Proof of change: The previous comparison excluded 56 relocation bytes.
The two object builds agree on symbol bytes, FDE extent and RELA fields.
Applying S + A − P to those 14 fields raises raw agreement from 571/626
to 626/626 without masks. Twelve incoming edges through 0x64e8bb0,
152 instructions and 18 branch destinations are checked. Shifting each
binding by eight and flipping one bit per byte break equality in all cases.

Runtime logs: result.json preserves both bodies, placed bytes, incoming
calls, witnesses and controls. offline.log records offline tests.

## Interpretation and limits

The cross path uses totals via 0x64e6d20. The isolated path searches
via 0x455cb20 and calls the summary through 0x64e95d8. Both paths can
reach the signed conversion and subtraction diagnostics. Names are inferred.
Twelve bindings have witnesses decoded from disjoint FDEs, selected using
known destinations. GOT targets are checked via RELATIVE relocations.
The remaining two are PC-relative data. The user_state.rs 89:60 record
is unique by path, length, line and column. The unreachable message has
151 copies. Selecting it by the recorded adjacent bytes uses known pool
layout. Other repeated locations are resolved by their witnesses.

This checks placement consistency. Original linker decisions, helper bodies,
full vtable contents, diagnostic provenance and unwind equivalence remain
open. No additional registry bytes or gate. Next compare the exception
table and frame instructions for the deficit caller at 0x3beb390.
