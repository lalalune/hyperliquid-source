# RE-007 #3916 — placing the cross-margin totals fold

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static observation.
The parent packet already qualified the non-relocation bytes. This experiment
asks whether other functions supply addresses that reproduce all 48 remaining
bytes of the complete totals FDE, ELF VA [0x3beb980,0x3bebd62).

## Reproduce

Run in the repository root on Linux x86-64 with Capstone 5.0.7, GNU readelf
and Rust 1.95.0 (59807616e, LLVM 22.1.2). Use fresh target directories.
The parent MIT harness, Cargo.lock, source hashes, release settings and
symbol/FDE extraction in verify.py are reused unchanged.

```bash
d=research/work-items/RE-007-node115-margin-folds
for out in /tmp/folda /tmp/foldb; do
  RUSTFLAGS='-C save-temps' cargo +1.95.0 build --locked --offline --release -j3 \
    --target-dir "$out" --manifest-path "$d/harness/Cargo.toml"
done
cargo +1.95.0 test --release --offline --locked -j2 \
  --manifest-path "$d/harness/Cargo.toml" --target-dir /tmp/ftests
python3 -B "$d/totals-placement/replay.py" /tmp/folda /tmp/foldb > /tmp/actual-totals
cmp /tmp/actual-totals "$d/totals-placement/result.json"
```

## Evidence and limits

Both builds agree on the entire compiler body and RELA tuples. The parent
symbol reader checks source unwind extent. Replay checks target .eh_frame,
12 incoming calls, 239 decoded instructions and 29 internal jump edges.
The raw bytes, branch pairs, addresses and original witness instructions
are in result.json. Each witness comes from a disjoint FDE decoded from
its start. For example, 0x3beb901 supplies the position summary slot,
0x3bebed5 the tree step and 0x3bec0ec the bounds panic slot. Signed
account value and balance overflow use qtys/mod.rs line 834, witnessed at
0x3bebfb2 and 0x3bec029. Both unsigned accumulators instead use line 833,
witnessed at 0x3bf4f0d. The mapping to value, requirement, notional and
balance is inferred from the parent totals.rs reconstruction.

Replay checks each witness against the previously observed destination,
resolves GOT slots through RELATIVE entries and checks Location file/line/column.
Only compiler RELA fields are written, with witness address (slot for GOT)
plus addend minus field VA. Raw agreement rises from 946/994 to 994/994
with zero masks. All 994 single-byte bit flips and 12 shifted destinations
break equality. Witness selection uses prior knowledge of linked addresses.
This verifies placement consistency, without predicting linker choices,
matching helper implementations, reproducing diagnostic data in Rust or
linking the whole ELF. No captured execution. No new denominator, registry
entry or gate requested. Next check the deficit producer at 0x3beb390.
