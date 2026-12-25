# RE-002 #11363 Chrono formatter failure paths and dynamic relocations

Foundation dependency, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 1836981cc2ea26e550aa3965520afb7cf4360c17. Static only.

## Evidence

Change types: non-ui
Test results: Python 3.12.3, rustc 1.95.0 (59807616e), rust-lld 22.1.2 and GNU readelf 2.42. Both builds agreed on the object, relocation dump and extracted sections.
Proof of change: RE-002-i3929-elf-chrono-locations already covers descriptor storage. Here the source expressions determine five line and column pairs independently. Linking their path references reproduces 720 .rela.dyn and 202 .rodata bytes outside those descriptors, with no overlap against 33,149 base data records.
Runtime logs: records.json contains ELF VAs, FDE bounds, original instruction bytes, generated Rust, source hashes, object relocations and wrong-link output. Its 21 proposed windows index the decoded linked.hex by byte offset.

## Reproduce

From repository root with the sibling chrono-long-months prerequisites and vendored chrono-0.4.38 in src/node115-base/vendor, run

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/chrono-panic-relocations
python3 "$p/replay.py" > work/panic-relocations.json
cmp work/panic-relocations.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

In the first formatter the LEA at 0x150e8d1 saves the internals location at RSP+0x108. The two ordinal guards at 0x150ea53 and 0x150ed38 branch above 732 to 0x1511a3d, setting a bound of 733. Zero after shifting right six branches to 0x1511a5a, which loads the date location and calls through 0x64df848. The three month guards at 0x150ea79, 0x150ed5e and 0x150ffdd reach 0x1511aa5, 0x1511a87 and 0x1511a69 respectively. Each sets a bound of twelve, saves the index and a distinct formatting location, then joins at 0x1511a42 for the call through 0x64df620. The expression coordinates corroborate short, long and English short month indexing in that order. All six FDEs agree. RIP displacement fields are decoded before instruction pattern checks.

The independent repr(C) model uses a slice and two u32 coordinates. File suffixes follow the vendored tree. The capture's build prefix and three placement VAs are explicit inputs. Caller operands locate the descriptors independently of the dynamic relocation addends. The sibling builder uses rustc --crate-type=lib --emit=obj -O and rust-lld -flavor gnu -shared -Bsymbolic with the recorded section starts. No Cargo dependencies. Each link emits five RELATIVE records. The target slot index locates three runs of one, three and one entries. Comparison includes every byte without masks.

## Results and limitations

Both endpoint flips per window failed equality. Shifting only the formatting path by one preserved the descriptor and string bytes and changed exactly the last three relocation records. The 30 matching descriptor checks receive no new credit. Layout is conditional on the observed placements. No full CFG, helper equivalence, panic reachability for valid inputs, global path merging or gate claim. Next test the writer vtable relocations reached from the adjacent fractional output arms against independently identified method bodies.
