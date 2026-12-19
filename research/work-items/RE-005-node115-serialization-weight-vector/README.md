# RE-005 #3929 · Which reader supplies the weight count and the weight value?

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis on d99a5fc8e4. No registry or gate change.

## Observations

The [joint heartbeat build](../RE-005-node115-serialization-heartbeat-bindings/)
gave a 562-byte vector and a 224-byte scalar. The earlier
[layout comparison](../RE-005-i3929-serialization-vec-decode/) reproduced
the 547-byte vectors in isolation. This build retains the actual callback
and uses a single u64 reader for the length and second element of the row.
Both corresponding object relocations reference the same symbol.

0x2707930 calls the group weight reader at +21. Ranges below are
half-open ELF VAs. Further offsets are decimal operand positions.

| Range | Observed edge |
| --- | --- |
| 0x2dd27c0..0x2dd297d | +16 supplies 0x29356c0 and +26 calls 0x232d520 |
| 0x232d520..0x232d743 | +29 calls 0x2cd7ac0 for the count |
| 0x29356c0..0x29357a4 | +20 calls 0x2cd7d20 and +75 calls 0x2cd7ac0 |
| 0x2cd7d20..0x2cd7d86 | 20-byte reader, raw equal |
| 0x2cd7ac0..0x2cd7ba5 | +89 jump table 0x60be8c, +172 slot 0x64e6c38 |
| 0x58225c0..0x58226fc | slow reader via that slot, +89 jump table 0x935c24 |
| 0x5822700..0x582270e | identical error specializations via 0x64e6c40 and 0x64e7f78 |
| 0x2318720..0x2318858 | dedup at group reader +107 |
| 0x26c6ef0..0x26c6ff1 | insertion sort at +361, memcmp via 0x64dfb50 |

The vector has the same fixed bytes as 0x232cb60. Its +352 growth
slot is 0x64e5018, which resolves to 0x59624d0. Substituting the
trailing vector while preserving this binding fails. The 14-byte error
specializations are checked for common code and CFA and counted once.
Both jump tables are checked from the unlinked section relocations and
target instruction boundaries.

## Interpretation and controls

The probe adapts the MIT vector packet's generic container and decoder
traits, the joint heartbeat source, and the [peer-chain](../RE-005-node115-serialization-peer-chain/)
slow paths. The size conversion from u64 to usize is specific to this
64-bit target. At a stride of 32, a limited decoder rejects counts at or
above 2^59 before the byte addition. Initial capacity is capped at
32,768 rows. The precharge is refunded one row at a time before the
callback. These are interpretations of the fixed instructions. Names,
source types and original codegen-unit boundaries remain inferred.

The unclaim source coordinate z_forks/bincode-fork/src/de/decoder.rs
93:13 is supplied as a probe input. The 24-byte record at 0x642e2a0
and its path through 0x434850 are checked in full. No instructions are
patched. The harness retains a separate upstream append consumer.
Removing it from the build shortens the vector to 546 bytes.

[Records](records.json) preserve object bytes, relocations, FDEs, hashes,
unwind programs and four mismatched boundaries. [Replay output](offline.log)
shows 2,343/2,450 bytes equal before placement, 2,338/2,338 fixed bytes
outside 28 four-byte PC32, PLT32 and GOTPCREL operands, all 275 CFA
and 52 LSDA bytes. Two captures agree. Controls flip a bit at each byte,
truncate each body, change frame programs and ranges and substitute the
wrong vector. None of these nine FDEs earns additional credit.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12 and Capstone 5.
Rust 1.95.0 (59807616e), edition 2021 except the edition 2024 allocator
shim, opt-level 3, overflow checks enabled, v0 mangling, PIE, seven
consumer codegen units, ThinLTO and saved objects. Initial capture used
--write. No compiled probe or target program is executed.

~~~sh
p=research/work-items/RE-005-node115-serialization-weight-vector
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/vector.py" >work/weight-vector.log
cmp "$p/offline.log" work/weight-vector.log
python3 -B -m unittest tests.test_serialization_addr20_u64_decode_115 tests.test_serialization_i3929_vec_decode_115 tests.test_serialization_greeting_maps_115 tests.test_serialization_heartbeat_snapshot_115
~~~

## Limits

Compiled and target lengths differ for growth 0x59624d0 (38/100),
tree collection 0x239f350 (383/384), shrink 0x24ce380 (348/334)
and long sort 0x4f383e0 (295/276). The caller at 0x2707930 supplies an
xref only. This probe does not simultaneously reproduce the outer
snapshot and the group. Allocator, panic and unwind runtimes remain
external. No vtable is identified here. Global placement, the other
vector specialization and whole-component identity remain open.
