# RE-010 #3925 | Ownership and ParentVaultState JSON readers

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 0420e8eabf. Can the four JSON struct readers be placed from
other readers and constant pools, with their exception tables intact?
Static analysis only. No binary execution. Four existing vaults rows
in fp-foundation retain their original pinnings as prior_candidate.

## Reproduce

Linux x86-64 at repository root, Python 3.12, pyelftools 0.33,
Capstone 5, GNU c++filt and rustc 1.95.0 (59807616e). Use fresh
output directories. The reader script replaces its own build trees.

```sh
set -eu
s=research/work-items/RE-002-node115-elf-json-struct-readers
p=research/work-items/RE-010-i3925-vaults-json-pairs
for dir in "$s" "$p"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
export CARGO_BUILD_JOBS=3
for out in work/jsonpair1 work/jsonpair2; do bash "$s/build.sh" "$out"; done
python3 "$s/replay.py" work/jsonpair1 work/jsonpair2
python3 "$p/check.py" work/jsonpair1 work/jsonpair2 >work/jsonpair.log
cmp "$p/offline.log" work/jsonpair.log
python3 -m pytest -q tests/test_elf_json_struct_readers_115.py
```

Reuse the MIT reader packet's Cargo.lock and first.rs and second.rs
derives, serde 1.0.229 and serde_json 1.0.154. Offline release,
ThinLTO, 16 CGUs and overflow checks. The objects are unlinked.
Both builds reproduce all 178 reader models and naming functions.
Only the four rows below receive new placements. Use --write to emit
records.json and placed.bin. Use --register and make catalogue for
the existing registry ids.

## Observations

All addresses are ELF VAs. Each interval is a complete .text FDE and
rebuilt STT_FUNC. Each object has one masked hit in .text. The columns
give initial raw equality, destinations from other readers over all
fields, and final raw equality. The two calls per row are decoded from
their enclosing FDE starts. records.json records those starts, the
source model indices, per-field witnesses, candidates and unwind bytes.

| Reader | Calls | Before | Peer fields | After |
|---|---|---:|---:|---:|
|Ownership 0x1ea8510..0x1ea8d00|0x1e8fd43 0x1e9013e|1814|52/57|2032|
|ParentVaultState 0x1f64650..0x1f64dde|0x1d72b40 0x1d8156c|1714|51/58|1934|
|ParentVaultState 0x3ff2cc0..0x3ff3486|0x3ef03f0 0x3efcf73|1766|52/59|1990|
|Ownership 0x402c950..0x402d18c|0x40101c6 0x40105be|1887|53/58|2108|

## Placement hypotheses

After inspecting the image, blank all four bodies together. The other
174 readers supply a unique destination for 208 fields when grouped by
target crate area, relocation kind and the original reader model's
role or constant. The first build layout also serves a third area, so
use the address partition in crate(). Reuse the model's normalization
of within-section addends to the addressed constant, including the
known read.rs line 597 to 570 difference. Mask only four-byte PC32,
PLT32 and GOTPCREL fields. Write S - P - 4 into the zero object fields.

For the remaining 24 references take the first compatible descriptor
and first compatible naming vtable above the area's shared &str
Expected vtable. Each has five candidates. A naming method must match
the compiled formatter including the text it references. The key f
precedes b in the fbonvl pool. The key ptc precedes its long struct
description. The four-byte mptc key occurs once in .rodata. These
are image-specific pooling and order hypotheses. Replacing a selected
table with any of the other four passes masking but fails raw equality
(32 alternatives). Shifted starts, truncation, sampled non-field flips
and each displaced operand changed by one bit are rejected.

Each saved object yields a 32-byte CIE, 84-byte FDE and 92-byte LSDA.
Replay the personality displacement with the prior outer-rmp slot,
verify its RELATIVE target, and place the CIE distance, start PC and
LSDA displacement. The full frames and all four unmodified exception
tables match. The CIE is shared. No independent unwind credit.

## Limits

7181 to 8064 equal bytes (+883), four unique intervals. No gate change.
Ownership uses f with alias fraction, b with alias basis. The former
is f64. The latter and the ParentVaultState mptc and ptc values remain
Read layout stand-ins with address parameters. Those destinations are
also witnessed from outside these readers. The original types, panic
source revision, transitive callees, global layout and whole-component
denominator remain open. Next compare 0x25decf0 and 0x46a6d80 to a
typed basis reader and test the caller layout on both sides.
