# RE-009 #3923 — Boxed seven-child ABCI state-root visitor

Can independent Rust recover the complete visitor selected by descriptor
`0x648ccc8`, including the order of the two equally sized final children?

Linux x86-64 #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base main `bf0aa906413e5f939677e90712503e713629347f`. Addresses are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: Valid open reconstruction scope on this revision.
`research/questions/qcp-root-cell-writer.json` links lalalune/hyperliquid-source
#3923 as the checkpoint and state validation epic. No hosting query was made.
The catalogue has zero ABCI extent mismatches and 2,311 relocation-qualified
first-party windows. The seed candidate list is empty.
[The census](../RE-009-node115-abci-vtable-census/targets.tsv) flagged this
visitor and [the compact locus analysis](../RE-009-i11359-compact-locus-cls-full/README.md)
identified the boxed payload under moh arm 1. The seven-child constructor
0x3b84b10 already has a window. Its paired visitor had no registered window.
This packet adds the Rust body, compiler output and [candidate](candidate.json)
for that visitor only. No shared registry or gate changes.

Test results: [Offline comparison and negative controls](offline.log).
Run from repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.32,
Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0 (59807616e).
`make doctor` completed. `make verify` passed artifact and import checks,
then stopped on the preexisting tools/elf_index.py packet digest mismatch.

```sh
set -eo pipefail
P=research/work-items/RE-009-node115-m-abci-a
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/replay.py" | diff -u "$P/offline.log" -
```

Replay compiles with `rustc +1.95.0 --edition=2024 --crate-type lib -O --emit=obj "$P/boxed.rs" -o "$d/boxed.o"`
where d is a temporary directory under work. Initial recording used
`python3 -B "$P/replay.py" --record > "$P/offline.log"`.
For inspection use `objdump -d --start-address=0x3b84b90 --stop-address=0x3b84ce5 artifacts/node/115/hl-node`.

## Observations

The LEA at 0x44e781e in the enum visitor references the 8/8 receiver
descriptor. Its RELATIVE entries at +24/+32 select visit and constructor.
FDE index row 64297 and the PC-relative record at 0xe3ec78 give
[0x3b84b90, 0x3b84ce5). All 54 instructions decode through RET with
one call and no branches. The payload pointer load at 0x3b84b9a precedes
seven singleton groups in offset order 0, 24, 112, 132, 153, 48, 80.
The last two descriptors have identical 32/8 layouts but distinct method pairs.

The whole Rust STT_FUNC in body.bin matches 318/341 bytes raw and 317/317
outside the five PC32 and one PLT32 four-byte operands listed in fields.json.
Replay checks every displacement against its destination, both method slots
of each target descriptor and the Rust dispatch slot for each field type.
It flips the second payload offset, a map descriptor displacement and the
helper displacement independently in memory and removes the final byte in a
fourth trial. Each mutation fails after digest validation.

## Inference and limits

Box and the 176-byte C layout model the observed indirection and offsets.
Field names and slot IDs are local labels. Ownership, original types and
the source ABI remain unproven. The external hooks stand in for child
operations and the seven-group consumer. Drop glue, vtable bytes, the
callee implementation, linked placement, state-root behavior and whole
node equivalence are outside this result. Next compare the child dispatch
inside 0x41ae3e0 against these ordered groups. Static only, no node execution.
