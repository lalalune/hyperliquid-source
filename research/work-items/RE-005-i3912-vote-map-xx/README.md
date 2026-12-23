# RE-005 #3912 · VoteGlobalAction xx map rows at 0x52ad1e0

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 8eca1a963a. Which row writer does the tagged xx arm use, and
does the untagged vote comparison's outstanding size discrepancy persist?
One relocation-qualified vendored dependency, no gate change.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Cargo 1.95.0,
Python 3.12.3 and pyelftools 0.33. Run from the repository root with
two unused output paths. Only the probe is compiled. No node, visor or
probe execution.

```sh
p=research/work-items/RE-005-i3912-vote-map-xx
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
for k in b c; do bash "$p/build.sh" "work/vote87$k" >"work/vote87$k.log" 2>&1; done
python3 -B "$p/census.py" work/vote87{b,c} >work/replay87.log
diff -u "$p/offline.log" work/replay87.log
python3 -B -m unittest tests.test_vendored_p20_rmp_115 tests.test_action_wire_i3912_serializers_rmp0814_115
```

Recording used --record, then --register via upsert_windows in the action-wire
shard and make catalogue. [build.sh](build.sh) stages the locked RE-010
rmp0814 harness and action model with the RE-008 global vote patch and Q
wrapper, and uses the RE-002 SmallIter over the ring and B-tree. It follows
[the Hip3 probe](../RE-005-i3912-hip3-map-entries/) for inlining, ThinLTO
import limit 250, 13 dependency and 12 final units, optimized release with
overflow checks. These are probe settings. The tagged envelope, other arm
and function pointer retention in [vote.rs](vote.rs) control instantiation.

## Evidence

ELF virtual addresses, exclusive ends. The comparison starts at the
12,641-byte VoteGlobalAction writer 0x53b7790. The object table matches
all 114 relative destinations at 0x923044. Entry 71 reaches 0x53b801c.
Both name operands agree with VoteGlobalAction and xx. The owned writer
has the same parent size but its 345-byte tagged writer fails the next
comparison. Following full borrowed symbols and target displacements gives

| Call VA | Destination | Equal outside fields in caller |
|---|---|---:|
| 0x53b8043 | 0x51230b0 tagged writer | 10717 |
| 0x512315a | 0x5307870 map entry | 462 |
| 0x5307a1e | 0x52ad1e0 collect_seq | 591 |

The [untagged state path](../RE-008-node115-vote-variant-writers/) through
0x5300ce0 shares this collector. Count it once. The ring passes the second
value at key +8 (0x52ad3b8), while 0x52ad3d8 calls the B-tree iterator.
Both direct paths emit 0x92 at 0x52ad451 or 0x52ad4e2. At 0x52ad50e the
key is a full word passed to 0x57d00b0. A byte at 0x52ad52a goes to
0x5322700, which ORs it with 0xc2 at 0x53227de before Marker::to_u8.
This supports (Index, bool) pairs for valid Boolean inputs. The Index name
is a model choice. The buffered path calls 0x5315850 and checks for u32
count overflow at 0x52ad49b before increment. The cold path references
rmp-serde/src/encode.rs line 525 column 17. No original type names or
behavior on invalid Rust values inferred.

## Implementation and limits

Without taking the collector address the control produces 1551 bytes and
omits the output-pointer return move. Retaining it separately restores
1557 bytes at 0x52ad1e0..0x52ad7f5. Both builds reproduce the entire
STT_FUNC and FDE comparison, 16 relative CFI rows and the 52-byte
eight-site LSDA at 0x39f76c. [census.json](census.json) records the inputs,
offsets and hashes. [offline.log](offline.log) records all 21 signed
four-byte PC32, PLT32 and GOTPCREL fields with addend −4. 1483 raw bytes
and 1473/1473 outside fields agree. Zero raw-equal functions. For each
field the checker verifies the target operand separately. Both size
changes and all 1557 single-byte XOR-1 controls fail.

Seven direct sites match outside fields in this build. Four other helpers
differ. Separate linked evidence reproduces write_array_len, write_uint
and B-tree next, including an rmp 0.8.15 comparison for write_uint.
The separate RE-010 tuple value object matches outside six fields whose
destinations are checked here. These are cross-checks only. Allocator and
panic slots, the source location suffix and the unwind import are checked.
No vtable operand observed. Exact build provenance, transitive helper
closure, runtime implementations and final placement remain open.

The same harness leaves iii (0x529dbc0) at 1570 bytes and ggg (0x52a65d0)
at 1657 versus 1573 each. These controls receive no credit here.
The [companion comparison](../RE-005-i3912-vote-text-maps/) isolates
both string specializations in a separate build.
