# RE-009 · Shared core open and descriptor cleanup

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with local storage work.

## What the core open shares

The [earlier native study](../RE-009-node115-owned-native-open/README.md)
identified the default-family path from 0x57c6530. A second path at
0x5828160 shares three callees. It loads a pointer and length at +8
and +16 through rdx. The borrowed String in the [Rust library](home.rs)
witnesses that input layout. The original path type and caller name
are unknown.

| Operation | Owned call | Second call | Target |
| --- | --- | --- | --- |
| Collect retained options | 0x57c683b | 0x5828228 | 0x5b9ae60 |
| Open the default family | 0x57c69b4 | 0x5828483 | 0x5828940 |
| Release descriptors | 0x57c701a | 0x58287a7 | 0x57e55a0 |

The open helper initializes a null error pointer and calls rocksdb_open
through 0x64e6f90. With no error it stores the handle at +8 and the
high-bit sentinel at +0. Otherwise it takes strlen, converts the
message with String::from_utf8_lossy, copies borrowed bytes if needed,
and calls free through 0x64e20d8. The fixture covers native failure
and success. Malformed native messages and allocation failures were
examined statically only.

At 0x5b9ae60 the iterator receives a first options record followed
by a range of descriptors with 64-byte stride. In the owned caller,
0x57c67f2 stores tag one, then 0x57c6816 and 0x57c6822 set both
endpoints to eight. This leaves just the database options to retain.
The descriptor vector release loads the destroy and deallocation
functions before the loop. Its unwind call at 0x57e564d selects
0x5b23500, which frees the name, destroys the options pointer at +32
and tail-jumps to 0x5b21a70. Nonempty descriptor cleanup is present
in the generic implementation and is outside the exercised opens.

## Comparison

| Target | Rebuilt dependency | Bytes | Raw equal | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5828940 | rocksdb 0.21.0 open_raw | 238 | 214 | 8 |
| 0x5b9ae60 | alloc Vec::from_iter | 643 | 612 | 9 |
| 0x57e55a0 | core descriptor vector drop | 221 | 197 | 8 |
| 0x5b23500 | core descriptor drop | 44 | 34 | 3 |

[Records](records.json) retain the target and object comparisons,
including both unmatched callers. [Rebuilt bytes](rebuilt.hex) are
concatenated in table order. The [verifier](verify_helpers.py) checks
complete FDEs, FUNC sizes, actual PC-relative fields and the linked
symbols, indirect slots and imports. Only the four-byte PLT32 and
GOTPCREL fields with addend −4 are masked. One low-bit mutation per
position must fail, including all 112 bytes inside those fields.
Three already covered helpers agree in this build.

The [compiler wrapper](inline.sh) sets the pre-link LLVM inline
threshold to 75 for this library. It keeps open_raw separate while
the driver retains normal ThinLTO. Six codegen units and the split
between library and driver are experimental. The 2,948-byte and
1,632-byte node callers correspond to 1,135-byte and 16-byte Rust
entries with extra outlined bodies of 4,719 and 4,753 bytes.
The verifier tracks the extra edges. Neither caller gets credit.
The C++ implementation, all helper placements, broader compatibility
and full storage identity remain open.

## Evidence

Change types: non-ui

Test results: [Logs](validation.txt) from two offline Cargo target
directories. Reproduce with the locked crates and native prerequisites
cached, from the repository root.

```sh
p=research/work-items/RE-009-node115-core-open-helpers
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Each [fixture](probe.rs) checks eight cache capacities
arithmetically and uses a zero cache override for native opens. Both
Exchange and Rpc reject a missing database without creation enabled,
reject a second handle through either entry, and retain the initial
owner count after unwind. Each reopens with its persisted key. A
missing shard, embedded NUL and blocked parent are separate controls.
Only project-authored binaries run, each under an isolated HOME.
