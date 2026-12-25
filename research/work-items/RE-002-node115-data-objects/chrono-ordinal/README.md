# RE-002 #11363 Chrono ordinal conversion in six formatter bodies

Foundation dependency analysis for Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b2fca1c40f3af6f97b207f597869b54ecc326ad3. Static only.

## Evidence

Change types: non-ui
Test results: Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0 (59807616e). Two builds yielded identical objects. All 731 valid dates passed the independent datetime check.
Proof of change: Parent objects.tsv.xz had zero compared bytes for each of six 733-byte objects. Independent Rust generated 4,398 raw-equal target bytes across those placements, no masks. Propose six .rodata windows from records.json using ordinal.hex decoded at offset zero. No overlap found in research/data-windows at inspection.
Runtime logs: records.json gives hashes, compiled disassembly, FDE triples (start, exclusive end, FDE VA), target bytes and 36 instruction traces.

## Reproduce

From repository root, no Cargo dependencies. The replay emits ordinal.hex from the compiled section.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/chrono-ordinal
python3 "$p/replay.py" > work/ordinal.json
cmp work/ordinal.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

The dep-vendored-crates-05 registry identifies 0x150e1d0 as Chrono DelayedFormat display. The same access pattern recurs in five more FDEs. All addresses are ELF VAs. Subtract 4096 for .text offsets, zero for .rodata. Linear decoding from each start reaches the indexed end. The selected accesses branch away above 732 or at 733, then address a byte with RAX plus a RIP-derived RCX. Each FDE selects one table six times.

The inferred index is twice a one-based day of year plus one for common years. Adding the byte gives month times 64 plus day times two plus that flag. The first site in each body adds and shifts right six. Indices 120 and 121 distinguish February 29 from March 1. Slots zero and one contain zero and have no date claim. The independent no_std generator walks month lengths at compile time. The safe wrapper's out-of-range return is only a probe convention.

Rustc --crate-type=lib --emit=obj -O produces PC32 at +0x10 with addend -4. S comes from the target LEA, P is its displacement VA. All 36 S-4-P fields agree under that placement. Substituting another identical copy fails every time. The compiled LEA uses RAX where the target uses RCX, so full instruction equality fails. One-byte shifts and flips at 0, 120 and 732 fail for every table.

## Results and limitations

No new code window, full CFG, callee, vtable, upstream index proof, independent link layout or gate claim. Next resolve the 16-byte month descriptors reached after the first shift, including the dynamic relocation addends.
