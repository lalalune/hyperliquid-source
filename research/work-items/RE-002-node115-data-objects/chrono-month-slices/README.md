# RE-002 #11363 Short month names through dynamic relocations

Foundation dependency analysis on Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2605a66af594344baff5f7dbecfdf5283796f2dc. Static only.

## Evidence

Change types: non-ui
Test results: Python 3.12.3, rustc 1.95.0 (59807616e), rust-lld 22.1.2 and GNU readelf 2.42. Two builds produced identical object hashes and extracted sections.
Proof of change: The sibling chrono-ordinal packet left the month pointers open. Six placements now match 216 .rodata bytes, 1,152 .data.rel.ro bytes and 1,728 .rela.dyn bytes. No masks or base registry overlaps. Propose the 18 windows in records.json with offsets into decoded linked.hex, subject to controller support for each section.
Runtime logs: records.json includes 53-byte target traces, object relocations, section hashes and wrong-placement output. linked.hex contains only independently linked sections.

## Reproduce

From repository root after replaying ../chrono-ordinal as documented there.

```sh
p=research/work-items/RE-002-node115-data-objects/chrono-month-slices
python3 "$p/replay.py" > work/month.json
cmp work/month.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Use each formatter's first guarded ordinal lookup from the sibling FDE traces. In the first body the LEA at ELF VA 0x150ea59 selects the ordinal table. After the shift and month bounds checks, the zero-based index is multiplied by 16. The LEA at 0x150ea83 selects 0x63fc410 and the indexed load reads its pointer. The first RELATIVE addend points to 0x465f87. All file offsets use ELF section headers.

The independent no_std Rust constant constructs twelve slices by splitting one packed month string. Rustc --crate-type=lib --emit=obj -O emits twelve absolute relocations. For each group rust-lld -flavor gnu -shared -Bsymbolic receives only the two observed section starts via --section-start. No target bytes enter the build. The first name address is an anchor. The remaining eleven addends follow from the Rust slice offsets. Each 24-byte RELA entry has offset equal to descriptor base plus 16 times index, type 8 and addend equal to name base plus three times index. All 72 complete entries agree. The on-disk descriptors contain zero pointer words and lengths of three.

## Results and limitations

First and last byte flips fail for all 18 ranges. Relinking the first array against the second name base leaves both data sections equal but changes .rela.dyn. A preliminary GNU ld 2.42 -shared -Bsymbolic link at the first placement wrote pointer addends into the descriptor words and failed raw equality. LLD reproduces the observed representation. This does not identify the original linker or predict section order, merging or placement. No full function, other helpers, vtables or gate claimed. Next follow the second guarded lookup to the full month strings.
