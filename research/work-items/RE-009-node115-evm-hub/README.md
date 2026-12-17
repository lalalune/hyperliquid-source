# RE-009 · EVM database hub constructor

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus local storage work.

## From restore to the shared hub

Which cache and shard group reach the EVM constructor? Both observed
callers first call [restore](../RE-009-node115-restore-mode-dispatch/README.md)
at 0x44681e0. At 0x3915ed3 the caller clears ecx. At 0x434bb4a the other
caller loads one. Both subsequently clear esi, selecting the absent
cache override, and pass the owned result to 0x38b3ad0. Each passes the
returned pointer in rsi through slot 0x64e9528 to 0x38c2690. The
[verifier](verify_hub.py) checks the two complete caller extents,
the argument instructions and all six calls.

The constructor formats the home, checks its parent at 0x38b3b70
and writes shard byte 2 at 0x38b3b94. It reserves one 16-byte entry.
The [fold](../RE-009-node115-native-hub-fold/README.md) at 0x37befd0
receives pointers to the home and cache pair along with that byte.
After the call at 0x38b3be9, zero entries bypass tree allocation.
One skips sorting and reaches the 112-byte leaf allocation. Counts from
2 to 20 would enter insertion sort and 21 or more would reach the
indirect sort call. These larger counts are generic collection paths.
Only one shard is supplied here. Tree insertion calls 0x3577e30.
The owned input is released through 0x38fe5f0 on return and unwind.

## Comparison

The [Rust reconstruction](hub.rs) uses a one-element iterator for EVM.
The earlier [core fixture](../RE-009-node115-core-hub/README.md) used
array iteration in both groups. The precise original expression is
unknown. With five codegen units, compiling the same module directly
into the [control](direct.rs) yields a 1,211-byte constructor and a
direct driftsort_main call. The library build places an indirect call
at +0x3f1, reproducing the target's slot. The crate boundary and
partition are experimental choices. [Control bytes](control.json)
retain the shorter result.

| Body | Start | Bytes | Raw equal | Relocation fields |
| --- | --- | ---: | ---: | ---: |
| EVM hub | 0x38b3ad0 | 1,212 | 1,024 | 49 |
| String write_char | 0x37be3c0 | 270 | 267 | 1 |
| Display error Debug | 0x37be350 | 25 | 21 | 1 |

[Target bytes and bindings](records.json) and [object bytes](rebuilt.hex)
cover complete FDEs. Only the hub is first-party. The comparison masks
four bytes at each checked PC32, PLT32 or GOTPCREL field, with addend
−4 except for the two +20 build-mode accesses. It checks target and
linked destinations independently, including four vtables, literal
payloads and the allocator, unwinder and memcpy references. All 1,507
single-bit mutations, one per byte position, must fail. The unwrap
location differs between db/src/db_hub.rs 25:38 and hub.rs 74:24.

Fourteen further comparisons agree without additional credit.
The parent check differs at +105, +108 and +109. The fold is 250
bytes against 335, driftsort_main 302 against 298, the temporary
hub destructor 41 against 246 and string reservation 127 against 142.
Prior separate matches leave these differences in this executable.
The full native open chain, untested generic counts, runtime snapshot
compatibility, linked layout and component identity remain open.

## Evidence

Change types: non-ui

Test results: [Offline runs](validation.txt) with the pinned Rust 1.95.0
toolchain, ThinLTO, overflow checks and cached RocksDB and Snappy.
Run from the repository root with the locked dependencies cached.

```sh
p=research/work-items/RE-009-node115-evm-hub
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: In each build, three synthetic homes exercise the
two shard groups. Copies of the handle map must retain the same Arc
pointers. A retained database keeps its directory after hub release,
then the last drop permits reopening and reading the stored key with
zero cache. Error controls check a missing shard, failed second open
and blocked parent on the core path. Only the Rust fixtures run.
