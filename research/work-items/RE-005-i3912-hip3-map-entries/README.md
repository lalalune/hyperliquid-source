# RE-005 #3912 · Hip3 caps, deployer fees and margin maps

Action-wire, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
How do the owned and borrowed MessagePack writers encode caps and
deployer fees, and how do the borrowed collectors distinguish margin
modes from margin table IDs? Six vendored-crates dependencies under
action-wire. No first-party or gate credit.

## Evidence

All addresses are original ELF VAs. census.py checks the signed dispatch
slots, key bytes and both inbound calls per row. The first two rows use the table
at 0x91d3ec in 0x519b9c0. The last two use the table at 0x91d3a4 in
0x519ac40.

| Index and key | Outer call | Tagged writer | Entry call | Entry FDE, end exclusive |
|---|---|---|---|---|
| 7 setOpenInterestCaps | 0x519c21f | 0x51251a0 | 0x5125236 | [0x5309180, 0x53093f2) |
| 13 setDeployerFees | 0x519c4dc | 0x512eff0 | 0x512f086 | [0x5309610, 0x530987c) |
| 13 setDeployerFees | 0x519b75c | 0x51265c0 | 0x512666a | [0x530c5c0, 0x530c82c) |
| 7 setOpenInterestCaps | 0x519b49f | 0x511ced0 | 0x511cf7a | [0x530ecd0, 0x530ef42) |

The last entry calls a collector with a 40-byte ring stride. The two paths agree about
the value at pair offset 24.

* Direct collector 0x52c69b0 advances by 40 at 0x52c6b73 and addresses
  the value at 0x52c6b7f. At 0x52c6cc9 it compares the first dword to
  one. Equality loads the word at +8 and reaches 0x57d00b0 through
  0x52c6cdb. Otherwise 0x52c6d11 emits 0xc0.
* Buffered collector 0x52cd710 advances by 40 at 0x52cd8e9 and computes
  +24 at 0x52cd8f5. Both pair calls go to 0x5312eb0. The check at
  0x5312fe4 selects the +8 word for 0x57cfd20 or nil at 0x531304a.
  Both unsigned writers have [linked comparisons](../RE-002-node115-rmp-encode-link/).

The MessagePack paths support Option<u64> as the cap value. This agrees
with the [compact JSON null branch](../RE-005-caps-map-5121bf0/),
[reader and builder](../RE-001-node115-map-builders-2da6f50/) and
[cleanup stride](../RE-005-i3912-hip3-prices-drop/).
A present zero takes the unsigned writer path. The word alone cannot represent absence. No
inference about business limits or treatment of invalid internal tags.
The other map uses the existing Hip3DeployerFee model. The two 620-byte
entries have identical fixed bytes. The first shares both write_str and
collect_seq destinations across its two paths. The second shares only
its buffered destinations with the first. The same distinction holds
for the two 626-byte cap entries. In the owned entry, 0x5309336 and
0x53093a3 both call 0x52cd710.

### Margin collectors

The borrowed root at 0x519ac40 selects two further paths. Each includes
a 494-byte tagged writer and a 615-byte map entry. The census follows
the three call instructions in the target and corresponding object
relocations, checking each complete parent outside its fields.

| Index and key | Outer call to writer | Writer call to entry | Entry call | Collector FDE, end exclusive |
|---|---|---|---|---|
| 12 setMarginModes | 0x519b0cd → 0x511ff90 | 0x512003a → 0x5309f90 | 0x530a13e | [0x529f210, 0x529f7b3) |
| 6 setMarginTableIds | 0x519b791 → 0x5121a00 | 0x5121aaa → 0x530cfe0 | 0x530d18e | [0x52df390, 0x52df8f2) |

At 0x529f519 the byte at r13 selects the value after the coin string.
Zero branches to the six-byte normal arm. One uses the seven-byte
noCross arm. The remaining valid case uses the fourteen-byte
strictIsolated arm. The literals at 0x93a379, 0x93a37f and 0x93a386
match the compiler data in a separate object. These are valid typed
cases only. The table path instead loads edx from [rbp] at 0x52df699
and calls write_uint at 0x52df6a2. This supports the u32 MarginTableId
projection. Both paths compare the running count with 0xffffffff
(0x529f4a2, 0x52df61f) before incrementing and take the overflow path
on equality. Neither path establishes business validation rules.

## Implementation and comparison

Starting at 16a103c42a, use the MIT RE-010-i3912-action-serializers-rmp0814
harness, its locked graph and src/node115-alt-trading-action-serialize.
[build.sh](build.sh) adapts only scratch copies. It uses the seven map
wrappers of the [JSON probe](../RE-005-i3912-pretty-vote-variants/),
substitutes the [RE-002 SmallIter](../RE-002-node115-vendored-p20-rmp-containers/lib/lib.rs)
inside Rows and keeps the pair projection inside next. It inlines the
map and newtype serialization and outlines rmp-serde 1.3.0 collect_seq.
The build uses release ThinLTO, overflow checks, 13 dependency and 12
final codegen units, a ThinLTO import limit of 250 instructions and
saved objects. hip.rs instantiates the borrowed
named and owned default paths. This is a probe of inlining and types.
The original compiler options, wrappers and active runtime config remain
unknown.

* Plain u64 on the map gives a 615-byte cap entry. Optional gives 626.
  With the original iterator projection outside next, the 831-byte
  buffered collectors differed at +494, a branch displacement. The
  SmallIter model reproduces both outside their 12 relocation fields.
* Two fresh builds agree on [bodies.bin](bodies.bin), the complete
  unmodified STT_FUNC sections in table order. [census.json](census.json)
  preserves hashes, raw differences, fields and caller details. Six
  distinct compiled symbols and six distinct target bodies yield four
  distinct unlinked byte strings. Compiler-generated name hashes vary between builds and are stripped
  after checking symbol identity within each build. Each equal-code pair has distinct
  relocation referents and is traced through its own parent. No twin
  extrapolation. Zero bodies match raw. The entries match 2,404/2,492
  raw bytes and 2,396 fixed bytes. The collectors match 2,680/2,821 raw
  and 2,657 fixed bytes. Total 5,084 raw and 5,053/5,053 outside the 65
  four-byte object relocations. Both extent changes per function and all
  5,313 individual XOR-1 mutations are rejected, including displacements.
* Each entry has four PLT32 calls, a PC32 overflow Location and a
  GOTPCREL panic slot. Collectors have 23 and 18 fields of these types,
  including three PC32 mode strings in the first. All addends are −4.
  Target and candidate agree on the rmp-serde/src/encode.rs suffix
  and 525:17 at 0x64a46c8. Directory prefixes differ. Slot 0x64df520
  resolves to the addition overflow helper at 0x1681da0. The collectors
  also use 0x64df480, 0x64df498 and 0x64df4a0, checked against the
  [allocator bindings](../RE-001-i3912-payload-clones/). The PLT jump
  at 0x63f0a50 resolves to _Unwind_Resume. No vtable reference.
* [offline.log](offline.log) records 14 equal relative CFI rows and no
  LSDA for each entry. Each collector has 16 equal rows and five call
  sites in a raw-equal 36-byte LSDA at 0x39eef8 or 0x3a16f0.

## Limits

Both outer functions match 2,939 fixed bytes each. Each owned tagged
writer matches 317 fixed bytes. Each borrowed wrapper matches 462 fixed
bytes. The checker follows their second entry symbols independently and
checks the original call sites. None of the parents receives new credit.
The two write_str functions rebuild at 532 and 1,271 vs 650 and 1,201.
At the default import limit, borrowed wrappers gave 327 vs 494 bytes
and borrowed collectors gave 1,111 and 1,248 vs 1,383 and 1,561. Forcing
write_map_len inline instead left one fixed byte wrong in each tagged
writer, at +73 or +90. With the unmodified rmp crate and import limit
250, all four distinct fee and cap collectors match outside their fields in the
same build as both outer functions and their four tagged writers.
Separate [string](../RE-002-node115-rmp-encode-link/) and
[container](../RE-002-node115-vendored-p20-rmp-containers/) comparisons
are rechecked for both strings and both direct collectors. The margin tuple writers, tuple and
sequence ends, finish_grow and reserve also qualify in this build.
write_array_len (672 vs 735), both tree iterators (503 vs 535),
write_uint (788 vs 405) and the string writers still differ. This
leaves one-build closure,
transitive helper operands, exact data paths and final ELF placement open.
Next isolate the two write_str code generation differences and test
input acceptance before changing shared payload definitions.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Cargo 1.95.0,
GNU binutils 2.42, Python 3.12.3, pyelftools 0.33. From the repository
root, use fresh directories. No probe or captured binary is executed.

```sh
p=research/work-items/RE-005-i3912-hip3-map-entries
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/hip86a
bash "$p/build.sh" work/hip86b
python3 -B "$p/census.py" work/hip86a work/hip86b >work/hipreplay86.log
diff -u "$p/offline.log" work/hipreplay86.log
python3 -B -m unittest tests.test_vendored_p20_rmp_115 tests.test_action_wire_i3912_serializers_rmp0814_115
```

Append `--record` to the census command to regenerate the binary and
JSON, then `--register` separately to register in the action-wire shard.
Run `make catalogue` and `make verify catalogue-check`.
