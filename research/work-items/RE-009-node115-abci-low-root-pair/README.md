# RE-009 #3923 · 64-byte state-root leaf

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bed621296afda778263ca117f99633bddff3e3bd. This closes the 252-byte
visitor left open by the [leaf writers](../RE-009-node115-abci-low-root-writers/README.md).
The only registered extent is the FDE [0x141b8a0, 0x141b99c).

## Target observations

The descriptor at 0x64886b0 gives size 64 and alignment 1. Its +24
relative relocation resolves to this FDE. Slot +32 resolves to the
six-byte jump at 0x141b890 through 0x64df4f8 to 0x141a020. The peer
method's purpose is inferred from the leaf family. No credit for it.

Before testing the node, the visitor loads bytes 0..32, stores them at
stack offsets 0x50..0x70, then loads bytes 32..64 and stores the full
input at 0x10..0x50. A non-leaf returns zero. On a leaf, capacity minus
length must exceed 64 for the inline copy. The output preserves byte
order and has no length prefix. The cold call at 0x141b938 takes a
pointer to the full input copy and length 64. The visitor returns 4
even after reporting a write failure.

A direct array copy produced 234 bytes and concatenating halves produced
236. Mapping references to two owned 32-byte words reproduced the extra
stack stores and the 0x90-byte frame. This is a model of the observed
copy, with no inference about the original field type or its caller.

## Static comparison

Two builds from separate empty Cargo homes and target directories gave
the same linked ELF SHA-256
`c6cf21f9860f6a7f6d992a8f98888be88f9b8e048bf6f968bf6cb825c8fe212c`.
Rust 1.95.0 (59807616e), edition 2021, opt-level 3, ThinLTO, 16 CGUs,
checked overflow and vendored tikv-jemallocator 0.6.0. Both builds retain
ELF relocations with --emit-relocs and --no-relax.

* 225/252 raw positions equal. All 220 bytes outside the eight four-byte
  fields match. The unmodified linked Rust body is in bodies.bin.
* The shared leaf verifier checks both FDEs, reads .rela.text, decodes
  both instruction streams and verifies each destination. It follows
  the buffered write, error formatting, stderr and cleanup GOT entries,
  checks both error drops, compares the diagnostic literal and resolves
  the unwind import. It separately binds all 15 fields of the 432-byte
  buffered fallback without registering it. Full edges and raw difference
  offsets are in records.json.
* All 19 mutations failed as required, including each displacement on
  each side, a wrong kind, an opcode mutation and truncation. Python
  tests redirect the descriptor to a shorter writer. Rust tests check
  non-leaf rejection, content order and buffer capacities 63, 64 and 65.

## Offline replay

From repository root with the leaf packet prerequisites installed, run

```sh
p=research/work-items/RE-009-node115-abci-low-root-pair
python3 "$p/verify.py"
python3 tools/run_tests.py --only tests/test_abci_low_root_pair_115.py
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/probe" cargo test --offline --locked --manifest-path "$p/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See offline.log. Replay rechecks each edge if checkout paths change linked
addresses. Neither captured executable runs. Transitive identity, unwind
and data closure and full ABCI coverage remain open. No gate change.
