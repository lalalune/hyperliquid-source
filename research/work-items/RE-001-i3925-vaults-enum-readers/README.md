# RE-001 #3925 · Four vault enum readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `vaults`. Rust and tool inputs from e992f99cc2eb9860aee38629ffe98e6a337a196e.
The four relocation-only rows in the [binary inventory](../RE-001-node115-vaults-binary-inventory/README.md)
are reproducible with two typed Rust bodies. All addresses below are ELF VAs.

## Evidence

| FDE start | Reader and caller | Unplaced equality | Fields | Placed equality |
| --- | --- | ---: | ---: | ---: |
| 0x1df1b70 | VaultRelationship JSON variant, 0x2666a60 and 0x2863eb0 | 320/378 | 15 | 378/378 |
| 0x22a79f0 | optional VaultSpotMode MessagePack, 0x19e7110 | 226/242 | 4 | 242/242 |
| 0x4515ea0 | same type, 0x305e730 | 226/242 | 4 | 242/242 |
| 0x4d43240 | same type, 0x48e2380 | 226/242 | 4 | 242/242 |

The caller leads come from inventory.tsv. The verifier decodes FDE extents from .eh_frame.
The JSON path compares six-byte normal and parent names and five-byte child at
0x1df1c41..0x1df1c8e. The second load in each pair starts four bytes into the same string.
The error path passes all three names in order. The visitor slot resolves to 0x292c750
whose formatter references “variant identifier”. The three MessagePack functions load
different copies of the EOF diagnostic, VaultSpotMode and the two one-byte variants D
and U. Their calls at +0xba go to 0x17b4db0, 0x2f34960 and 0x478e840 respectively.
The middle call cannot reuse the first displacement.

The independently compiled readers use the field layout from
[the L1 reader](../RE-001-node115-l1-vault-reader/reader.rs) and the mode enum from
`src/node115-alt-trading-action-deserialize/src/vote_global.rs`. The function pointer
keeps the option decoder out of the call site. The verifier extracts the named
ThinLTO sections and validates every emitted RELA offset, kind, addend and function
name. [unlinked.hex](unlinked.hex) contains only those Rust object bytes, JSON first.
The three option windows reuse one object. For each PC32, PLT32 or GOTPCREL operand,
the signed displacement is binding + addend − field VA. Bindings are fixed inputs
observed by static disassembly of #115. No target bytes are copied into source and
no bytes are masked. [records.json](records.json) preserves all bindings, slot
resolutions and both hashes. Each single shifted binding and each changed first
opcode fails equality, 31 controls in all.

## Reproduce

Run at repository root on Linux with Rust 1.95.0 and Python with pyelftools 0.33.
Only the Rust probes are built. Neither the probes nor the captured node are run.

```sh
P=research/work-items/RE-001-i3925-vaults-enum-readers
for n in 1 2; do
  CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/reader-$n" RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build --manifest-path "$P/harness/Cargo.toml" --release --offline --locked
  python3 -B "$P/verify.py" --build "work/reader-$n"
done
python3 -B "$P/verify.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Limits

Both builds reproduced 620 unlinked bytes. Equality after placement is conditional
on the stated symbol addresses. Function names are inferred from compiled symbols,
the slot destinations and FDE starts are checked, and callee semantics are outside
this comparison. The serde_json source Location is different. The target refers
to read.rs line 570 column 9, while the vendored 1.0.154 discard increments the
index at line 597 column 9. The comparison covers the code reference only.
No independent link, full data or unwind identity, new registry credit or gate
change is claimed here. The next step is to reconcile these rows with the owner
and relocation evidence used for the current component denominator.
