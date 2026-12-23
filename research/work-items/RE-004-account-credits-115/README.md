# RE-004 #3908 · Signed credit and checked credit/debit paths

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 783c219106 with the lane's position-ratio comparator.
The [residual ledger](../RE-001-node115-fde-residual-ledger-s3/residual.tsv)
and [assets inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv)
provide the ownership leads. The two credits are bracketed residuals.
The debit is cited by the vaults inventory. The
[owners table](../RE-001-node115-function-owners/owners.tsv.gz) labels
all three as assets leads. Locations can be inlined. The matching
account layout, callers and shared helper chain below support keeping
the three operations together. Count each body once.
Names follow [account ledgers](../RE-010-node115-account-ledgers/)
and [perpetual distribution](../RE-010-node115-exchange-perp-distribution/).

## Reproduce

Use Linux x86-64, rustc 1.95.0, the checked image and the vendored
dependencies. From the repository root run

```sh
p=research/work-items/RE-004-account-credits-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
b=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4477930 --stop-address=0x4477cf4 "$b"
objdump -d -Mintel --start-address=0x4472ea0 --stop-address=0x447329a "$b"
objdump -d -Mintel --start-address=0x4717ed0 --stop-address=0x4717fa2 "$b"
objdump -d -Mintel --start-address=0x447db40 --stop-address=0x447df3c "$b"
```

[replay.sh](replay.sh) builds locked dependencies offline, runs the
independent tests and checks two fresh objects against the saved data.
[offline.log](offline.log) contains the versions, hashes and outcomes.
No captured code runs.

## Observations

The three direct payments at 0x4479617, 0x4479846 and 0x44798d3 call
0x4477930 with signed amounts. The vault transfer at 0x44aeddd calls
0x4472ea0. There, TEST/JS at 0x4472eb1 checks bit 63 before any map
access. The cold edge reads the 43-byte Result unwrap text, a Debug
vtable at 0x648c598 and qtys/mod.rs line 847 before calling through
0x64df6a0. The shared path is consistent with a checked u64 to i64
conversion followed by the same signed credit.

The same vault transfer first calls 0x447db40 via 0x64e7170 at
0x44aed93. It applies the identical checked conversion before a
saturating subtraction. Its reporter uses impl_ntl.rs line 70. All
three use the same table and membership paths.

All three call 0x4717440 with the 20-byte key and pass the hash to 0x3ee6740.
The latter checks the key at +128 of 152-byte entries. The handle goes
to 0x4717ed0. Its vacant path constructs the 120-byte default and its
occupied path bounds-checks the slot. The credit callers save user +0x20,
ensure membership at owner +0x128 even on a zero credit and add at
user +0x48. Overflow calls through 0x64e4ea8 with qtys/mod.rs line
834 and stores a saturated result if the reporter returns. The code
then compares the saved and reloaded +0x20 zero status. A transition
to zero removes from owner +0x110 via 0x3903190. A transition from
zero uses the same 0x3708fc0 insertion boundary as the touched set.
These two branches exist in the target. The isolated arithmetic writes
only +0x48 and does not induce either transition.

## Implementation and comparison

[credit.rs](credit.rs) uses a Cell to preserve independent reads of the
address across calls. This is a compiler model, with no claim about
the source type or concurrent mutation. The removal path borrows the
cell only during a synchronous comparison of byte keys. A shared key
reference produced 956 bytes for the signed path and delayed its first
copy until after hashing. Forcing the membership helper inline with
the Cell produced 1029 bytes and a second vacant-entry temporary.
Normal inlining removed that temporary. The tests check offsets,
zero, repeated and similar keys, unchanged membership, bounds and
overflow recovery. Only the test build supplies a reporter.

[check_credits.py](check_credits.py) checks each actual STT_FUNC, full
ELF .text FDE, CFI and CIE outside the FDE link fields. None has an
LSDA. It verifies the GLOB_DAT memcmp slot and both R14 calls per
function, direct edges, relative slots, panic text, vtable
header and target source coordinates. Placement uses observed
destinations for four-byte PC32, PLT32 and GOTPCREL fields with addend
−4 and enforces consistent symbol assignments across all three roots.

| FDE | Raw equal | Fields | Same-size masked matches | Mutations rejected |
| --- | ---: | ---: | ---: | ---: |
| 0x4477930 | 926/964 | 10 | 1 | 974 |
| 0x4472ea0 | 965/1018 | 14 | 1 | 1032 |
| 0x447db40 | 969/1020 | 14 | 1 | 1034 |
| 0x4717440 | 359/363 | 1 | 3 | 364 |
| 0x45927a0 | 471/471 | 0 | 2 | 471 |
| 0x3ee6740 | 284/316 | 8 | 1 | 324 |

Each target byte flip and each one-byte destination shift fails.
All six bodies agree after placement. Only the three account writers
are in [bodies.bin](bodies.bin). Support follows actual object calls
and is stored in [records.json](records.json) without new dependency
or twin registrations.

## Limits

The user projection represents initial storage words, without owning
the nested maps. The local create, put and remove bodies are respectively
1064/210, 2576/277 and 841/377 bytes in compiled/target size. No matches
claimed for those helpers, diagnostic data identity, vtable code,
system memcmp, allocator or final linking. No gate requested. Can the
entry insertion remain outlined and recover 0x4717ed0 in this object?


## Review fix, 2026-12-23 (assets lead)

Node 115 loads `l1/src/qtys/mod.rs:834:1` (cash add alert), `l1/src/qtys/mod.rs:847:1` (checked u64 -> i64 amount) and
`l1/src/qtys/impl_ntl.rs:70:1` (cash sub alert) in 0x4472ea0, 0x4477930 and 0x447db40; all are macro invocation sites.
The harness had them inline in `credit.rs`. They now come from `overflow_alert!` and `signed_from_unsigned!` invocations
at those lines and columns (`[path]` modules `l1/src/qtys/mod.rs` and `impl_ntl.rs`; names provisional); the arithmetic
stays at the call sites. `replay.sh` passes `--remap-path-prefix PACKET/l1=l1`. In the built object `credit` loads
mod.rs:834:1, `unsigned` mod.rs:834:1 and 847:1, `debit` impl_ntl.rs:70:1 and mod.rs:847:1, as in #115. bodies.bin
is unchanged and the raw-equal counts are the same; records.json changed only in symbol names.
`tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
