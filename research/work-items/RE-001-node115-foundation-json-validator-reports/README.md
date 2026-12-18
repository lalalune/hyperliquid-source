# RE-001 #3906 · JSON validator state and publisher report rows

Foundation, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference ec97d88cb2. Do the two visitors using the same
20-byte key reader require different key types in this model?

## Evidence

Complete .eh_frame ranges in half-open ELF VAs. The 0x3ef45b0 path
calls 0x3cafff0 at 0x3ef5d46. The 0x400cec0 path calls 0x3c828d0
at 0x400d973. Both visitors call 0x421a240 immediately after the
has_next_key path. The next_value_seed calls have different targets.

| Range | Caller site | Value helper / struct reader | Raw | Outside fields |
|---|---|---|---:|---:|
| 0x373ab80..0x373ae51 | 0x3cb0222 | 0x3f4bd60 / 0x410d5f0 | 686/721 | 681/681 |
| 0x375bfd0..0x375c2b1 | 0x3c82b16 | 0x3f4b520 / 0x40b14f0 | 702/737 | 697/697 |

The first struct reader refers through 0x647d220 to the three-element
CValidatorState string at 0x7c34bb. Direct references name register_time,
last_signer_change_time and delegations_blocked. The second refers through
0x647d240 to the two-element PublisherVisorVersionReport string at
0x7c3530 and names version and time. Growth through 0x64e6710 resolves
to 0x43bcb40 with stride 48. Growth through 0x64e65a0 resolves to
0x43bd400 with stride 56. The collectors are 0x3cbe700 and 0x3cb8b40.

## Implementation and comparison

The MIT probe uses the RE-008-alt-oracle-hip3-template map, keys and
validator state. The report layout follows the model in
RE-002-node115-elf-json-struct-readers. Each value type has two consumers
to test both key choices with the same out-of-line value seed. The
CValidator key qualifies for the first and User for the second. Swapping
them gives 720 and 736 bytes respectively. This discriminates compiled
instances under these settings. Nominal key types and optional version
encoding remain inferences.

Two clean builds yield identical records. Two relocation-qualified
visitors, zero raw-equal bodies. 1,388/1,458 raw bytes agree and all
1,378 bytes outside 20 four-byte PC32, PLT32 or GOTPCREL fields with
addend -4 agree. census.json contains the post-ThinLTO symbol identities,
body hashes, offsets, resolved targets and unwind evidence. The shared
comparator checks CIE, FDE and LSDA, accounting for the personality,
CIE reference, initial PC and LSDA pointer separately. The replay checks
end, key error, value error and duplicate branches. It rejects shifted
starts and flipped opcodes. Every displacement mutation and each sibling
value reader, growth slot and collector substitution passes masking and
fails binding.

## Remaining gaps

Both 182-byte value helpers qualify separately with 167 raw bytes each.
The replay checks their +0x91 operand against the corresponding model
symbol and target struct reader. The struct readers differ at 2,500/2,572
and 2,167/2,254 bytes (probe/target). Collectors differ at 459/453 and
447/441. The report growth body is 88/100 and the state growth symbol
has no local definition in the selected objects. No helper credit, data
or vtable closure, linked ELF claim or gate change. Next isolate the
absent-field and duplicate-field paths in those struct readers.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
Capstone 5, pyelftools and GNU c++filt. Use fresh outputs at repository
root. build.sh and Cargo.lock select offline ThinLTO release builds with
overflow checks, v0 symbols and 16 codegen units. Static analysis only.
No candidate or captured program runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-validator-reports
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/reports25-$i"; done
python3 -B "$p/replay.py" work/reports25-1 work/reports25-2 >work/reports25.log
cmp "$p/offline.log" work/reports25.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses census.py
with --register followed by make catalogue.
