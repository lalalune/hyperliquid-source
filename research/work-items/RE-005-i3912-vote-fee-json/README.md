# RE-005 #3912 · Vote-global NewFeeSchedule JSON reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c63211e846. Which reader consumes the pair of identical
string slices prepared by both vote executors, and which fields
does it accept? Static analysis only. These are three foundation
dependency windows reached from the action-wire inventory. No first-party
credit, duplicate caller credit or gate change.

## Evidence

Original ELF virtual addresses, exclusive ends. The two 44,573-byte
executors at 0x538cd30 and 0x5397b50 call the same 315-byte body at
0x539085d and 0x539b67d. Just before the first call, 0x5390823 through
0x5390848 write the same pointer and length at stack offsets 0x130
and 0x150 with 16 zero bytes at 0x140. This fits serde_json StrRead
with raw_value. At 0x5258d59 the wrapper passes the constructed
deserializer into 0x5268f00. Tag 2 at 0x5258d5e skips the trailing
input scan. Otherwise the copy is 200 bytes. The loop at 0x5258da0
accepts bytes 9, 10, 13 and 32 by testing 0x100002600 with an unsigned
upper bound of 32. Byte 11 and byte 33 both fail. Reaching the end
succeeds. A trailing nonspace writes error code 0x16, calls peek_error
at 0x5258dd9 and drops the copied schedule at 0x5258dee. The unwind
path calls the same drop at 0x5258e1d.

The reader maps eight entries through the table at 0x9200d4. The
expectation slice at 0x64a40c8 points to `struct NewFeeSchedule with 8 elements`
at 0x9202e5. The duplicate-field branches use the same format record
at 0x43351a and the following keys, in the declaration order of
[the existing family B model](../RE-002-node115-serde-family-b/harness/l/src/misc.rs).
The option roles below are inferred from that model, the literal operands
and the calls in both the map and sequence paths.

| Key | Literal | Option reader |
|---|---|---|
| rates | 0x920200 | 0x4d42710 |
| tiers | 0x920270 | 0x4d446d0 |
| referralDiscount | 0x4501e0 | 0x4d42c50 |
| referrerKeep | 0x920299 | 0x4d42c50 |
| destination | 0x920265 | 0x4d43510 |
| extraDestinationFractions | 0x9202a5 | 0x4d44990 |
| stakeDiscountTiers | 0x9202be | 0x4d437a0 |
| weighSpotVolumeDouble | 0x9202d0 | 0x4d42fd0 |

The final two sequence reads are outlined. The call at 0x526a0f6
reaches 0x5257bc0, whose 0x5257c07 call selects 0x4d437a0.
This option reader references StakeDiscountTiers at 0x929bd4.
The next call at 0x526aac5 reaches 0x5257c40 and then 0x4d42fd0
at 0x5257c81. The map path calls them directly in the opposite
address order at 0x5269714 and 0x526953d.

## Implementation and comparison

The [probe](main.rs) retains a function pointer to the generic call.
[build.sh](build.sh) uses the locked family B library without its
bulk JSON feature and the locked liquidate probe's jemalloc dependency.
The reader instantiation uses the repository's unmodified serde_json
1.0.152 and memchr 2.8.2, as suggested by the
[error position work](../RE-002-node115-json-read-positions-link/).
The family B lock itself specifies 1.0.154. Both versions are compiled,
with the older one selected explicitly for this call. This is a compiler
experiment, with no inference of an original Cargo graph.

| Full FDE | Raw equal | Fixed equal | Fields | CFI rows | LSDA bytes |
|---|---:|---:|---:|---:|---:|
| 0x5258d10..0x5258e4b | 286/315 | 279/279 | 9 | 6 | 44 |
| 0x5268f00..0x526af15 | 7616/8213 | 7605/7605 | 152 | 16 | 296 |
| 0x525c120..0x525c1f7 | 189/215 | 187/187 | 7 | 12 | 16 |

Zero raw-identical, three relocation-qualified, zero unmatched in this
selection. [census.json](census.json) records the original object fields,
86 PLT32, 48 PC32 and 34 GOTPCREL, each four bytes with addend -4.
[bodies.bin](bodies.bin) holds the unlinked compiler output. Every
target displacement is decoded and pinned. Both Expected vtables have
equal fixed data and qualified method bodies at 0x5c4f180 and 0x5616550.
All seven distinct option bodies match outside their own relocations.
The [log](offline.log) includes 55 matching call-site rows across three
raw-equal LSDAs and the controls. Both builds reject shortened and
extended extents in the replay of their common output, and changing
any one byte by XOR 1 is rejected even inside a relocation.

At 16 final units the wrapper measures 335 and the reader 8,584,
reproducing the [earlier reader miss](../RE-002-node115-serde-family-b/).
At six units with 1.0.154 and memchr 2.8.3 the wrapper and reader have
the right lengths but the shared peek_error is 207 bytes against 102.
With 1.0.152 and 2.8.2 all 18 references resolve to one qualifying
peek_error. No helper count is added for this or other existing windows.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools
0.33 and binutils 2.42. Run at the repository root with new output
directories. No captured or probe executable is run.

```sh
p=research/work-items/RE-005-i3912-vote-fee-json
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/fresh23-control --build --control
for i in a b; do bash "$p/build.sh" work/new27-$i work/fresh23-control; done
python3 -B "$p/census.py" work/new27-{a,b} >work/replay27.log
diff -u "$p/offline.log" work/replay27.log
objdump -d -Mintel --start-address=0x539081b --stop-address=0x539086b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5258d10 --stop-address=0x5258e4b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5268f00 --stop-address=0x526af15 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x525c120 --stop-address=0x525c1f7 artifacts/node/115/hl-node
```

Use --write to regenerate the two comparison files and --register
to route the registrar's delta to the vendored-crates and rust-core
shards. Then run make catalogue.

## Results and limitations

The comparison covers 8,091 of 8,743 raw bytes and all 8,071 fixed
bytes. The StrRead parse_str call via 0x64e08f8 reaches 0x5c56b60,
619 bytes against 1,069 in the build. BTreeMap drop at 0x5246190 has
the right size of 845 but 14 fixed bytes differ, listed in the records.
Three panic locations agree on suffix, line and column, with different
path lengths. The memcpy import, allocator and unwinder bindings do
not establish leaf identity. The two executors, final link, transitive
dependencies and behavior on real votes remain open. Next isolate the
string parser's inline choices at 0x5c56b60.
