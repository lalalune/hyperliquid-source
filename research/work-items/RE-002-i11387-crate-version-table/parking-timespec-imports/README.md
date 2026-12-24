# RE-002 #11387 · Clock imports and error handling in the parking_lot builds

Foundation, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 28804d045f54cc85ee118315539755207293b84c. This packet alone
extends the [unlock call evidence](../parking-unlock-clock/README.md).

## Evidence

The std census already measured Timespec::now. Here both 0.12.2 and
0.12.3 Condvar links follow unlock's exact PLT32 symbol into their
ThinLTO std object and linked cdylib. [Offline log](offline.log) records
the two GLOB_DAT pairs in each link and the target. At ELF VA 0x5c842ed
clock_gettime@GLIBC_2.17 goes through 0x64e1248. On a return of -1,
0x5c84341 calls __errno_location@GLIBC_2.2.5 through 0x64dffc8.
The other failure path compares nanoseconds unsigned against 1000000000.
Both share a 43-byte message and the error vtable at 0x64c3270.
Three 24-byte records agree including zero pointer fields. RELATIVE
addends lead to the same 17-byte string and two references to the same
84-byte source path. The 32-byte vtable also agrees before relocation.

## Implementation and comparison

ELF FDE intervals and per-release results from the same linked consumer

| Body | Raw object | Placed |
|---|---:|---:|
| 0x5c842e0–0x5c843a9 clock | 149/201 | 201/201 |
| 0x5ca5610–0x5ca5616 Debug shim | 3/6 | 6/6 |

Zero raw and two placed matches per release. All 16 and 1 signed S-4-P
fields respectively use conditional target addresses. No masks.
The FDE points to 40 identical exception bytes at 0x3ff0d8 (ff9b
encoding). Boundary and relocation flips and one-byte shifts of the
three pointees and exception table reject.

**Two different extents per build.** The vtable destructor and both
cleanup calls converge on 0x5c74b90 (206 bytes) versus a single 138-byte
probe function. The vtable method at +24 jumps through 0x64e1878 to
0x5ca7ea0 (1237 bytes) versus 1229 in each probe. Full bytes retained,
no aligned credit. Other sysroot experiments match these functions
separately. This consumer does not reproduce the complete call chain.
Panic helpers and whole-image identity remain open.

## Reproduce

From repository root use the two clean builds documented in the
[unlock packet](../parking-unlock-clock/README.md), with unchanged
dependency inputs, Rust 1.95.0 sysroot (MIT or Apache-2.0), ThinLTO
and saved objects. No execution of the probes or captured program.

```sh
set -e
q=research/work-items/RE-002-i11387-crate-version-table/parking-timespec-imports
for d in work/u87a work/u87b; do
  python3 -B "$q/compare.py" "$d" >"$d.clock"
  cmp "$q/offline.log" "$d.clock"
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Both runs agreed. No gate or additional coverage requested. The two
imports are specific to this path and do not settle integrated loader
order or exclude either parking_lot version. Next isolate which genuine
consumer configuration reproduces both larger cleanup dependencies
without losing the clock match.
