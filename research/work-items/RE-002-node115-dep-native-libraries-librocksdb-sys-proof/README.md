# RE-002 #3929 · #115 librocksdb-sys iterator cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`. Storage and native
build provenance. All addresses are ELF VAs before load bias.

Which scan exceptions enter the Rust iterator destructor, and can an
independent build explain every byte through the native release boundary?

## Observations and coordinator candidate

The catalogue already records exact native wrappers, including the newer
RangeSync match at 0x604d7b0. The candidate here upgrades the existing
`node115-sysroot-storage-reads-26ac0f0` interval [0x26ac0f0,0x26ac157).
Zero new coverage. No registry or gate edits.

[RE-009](../RE-009-node115-native-block-reads/README.md) located the cleanup
call and compared 87 fixed bytes. [drop.rs](drop.rs) independently models
the ownership order with Rust Drop, optional byte vectors and a jemalloc
boundary. Its opt-level 2 release section reproduces that packet's pre-link
SHA-256. Level 3 gives 68 bytes with the same four symbols and fails extent.
The catalogue says MultiThreaded while the prior pre-link record says
SingleThreaded. This body cannot distinguish those type parameters.

[Offline log](offline.txt) contains both compiler sections in hex, RELA
records, raw differences, FDEs, helper hashes and controls. For each symbol
the verifier locates the sole .got RELATIVE addend equal to the corresponding
registered, hash-checked helper start. Each signed GOTPCREL field must equal
slot minus four minus field VA. No masks, operand copying or text patching.
The 16 differing bytes at offsets 23–26, 33–36, 58–61 and 91–94 are all
accounted for (103/103). Normal scan calls independently use the same slots.

| Release order | GOT | Destination | Observation |
|---|---|---|---|
| iterator +0x38 | 0x64e50a8 | 0x5d347e0 | nonnull inner pointer dispatches through vtable +8, wrapper delete size 8 |
| options +0x30 | 0x64e5b88 | 0x5d34d20 | optional indirect manager call, wrapper delete size 208 |
| lower and upper storage | 0x64df4a0 | 0x635de30 | conditional sdallocx call then conditional tail jump |

Both native deletes resolve through the same _ZdlPvm JUMP_SLOT. Dynamic
iterator class, manager value and runtime allocator state remain unknown.
The Rust FDE has a separate comparison. Its 40 bytes from the range field
through the final CFA instruction agree. Object-only trailing four zero
bytes, record length, CIE reference and PC placement are excluded from
that count. The target PC and range are decoded separately.

## New scan unwind evidence

The scan FDE 0x112b9ec describes 0x2698000..0x26985cc. Its zPLR augmentation
leads to LSDA 0x22c9c0. Of 15 call-site records, three cleanup ranges
reach the call at 0x269852a with the iterator at rsp+0xd0.

| Protected call | Landing pad | Route before shared cleanup |
|---|---|---|
| 0x2698337 | 0x2698505 | direct to shared cleanup |
| 0x26983c8 | 0x26984ed | calls 0x26b51d0 on rsp+0x110 first |
| 0x2698413 | 0x2698505 | direct to shared cleanup |

The pair-drop interpretation of 0x26b51d0 follows the storage catalogue.
The CFG walk follows ordinary branch successors with returning calls.
It establishes static cleanup reachability only. Redirecting the middle
record to the other valid pad loses the pair drop and fails verification.
A separate corrupted GOT displacement fails placement independently of
the file digest. Both controls operate on temporary copies.

## Provenance and replay

The vendor inventory and build-provenance agree with three unversioned
z_vendor/rocksdb paths beginning at file offset 0x430b2a. The wave-2
probe uses rocksdb 0.21.0 and librocksdb-sys 0.11.0+8.1.1 (archive
checksum in log). The [GCC 13 source link](../RE-002-node115-rocksdb-snappy-source-link/README.md)
supplies the native attribution. This replay uses its registered bodies
and compiles only the independent Rust probe. The exact node lock,
private edits, feature set and global optimization flags remain unresolved.
The probe is compile-only. No captured code runs.

From the checkout root with Rust 1.95.0, Python 3.11+, Capstone and pyelftools,
run the following. The packet contains only this report, the probe, verifier,
raw output and relative manifest.

```sh
set -e
p=research/work-items/RE-002-node115-dep-native-libraries-librocksdb-sys-proof
python3 "$p/verify.py" >work/dep-rock-replay.txt
cmp "$p/offline.txt" work/dep-rock-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Baseline `make doctor` passed. `make verify` passed import verification then
stopped at `verify_packets: Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs`
before packet edits. Validation is isolated to this packet.

## Integrated replay

On 7e7d60e69b2e5b048a1e1b3d982e7a59b66d3b8c the compact catalogue omitted
`raw_difference_offsets` and the original verifier stopped with a KeyError.
The complete vectors are preserved from the original catalogue blob
`4c7bcc7e5942dd567cef0df50bffb7dcf3c51af8`. All retained fields of the
relevant rows agree with that version. The verifier independently recomputes
the byte positions from the candidate and #115 and checks the historical
positions, the relocation fields, the raw counts and the catalogue vectors
when present. The corrected offline run with rustc 1.95.0, Python 3.12,
pyelftools 0.32 and Capstone 5.0.7 on Linux x86-64 reproduces the original
comparison log byte for byte. The negative controls are unchanged.
