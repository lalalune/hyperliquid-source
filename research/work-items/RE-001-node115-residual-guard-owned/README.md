# RE-001 #3929 · Shared error duration guards in owned MessagePack buffers

ABCI, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1d7bf13cce. Does the [borrowed guard record](../RE-001-node115-residual-funding-guard/README.md)
also reproduce both remaining owned-buffer S3 writers in this lane?

## Evidence

ELF VAs with exclusive ends, code file offsets VA minus 0x1000.
Each parent writes the overlapping immediates `ur_guard` at +5 and
`err_dur_` at +0 before the first call. A separate path names the field
`g` and passes a pointer at +0xd0. Both call the same complete FDE.

| FDE | Parent | err_dur_guard call | g call | Tuple call |
|---|---|---|---|---|
| 0x2d4f0a0–0x2d4f464 | 0x2d18590 | 0x2d1869d | 0x2d18888 | 0x2288158 |
| 0x38dbef0–0x38dc2b4 | 0x38b8ee0 | 0x38b8fe8 | 0x38b9122 | 0x41be6e8 |

Both parents also call `mpcg` writers. [check.py](check.py) follows
0x2e49310 → 0x22096a0 → 0x2288020 and 0x391a550 → 0x4135360 → 0x41be5b0
to the same two targets, including both iterator branches. Compare the
[price key analysis](../RE-015-spot-mark-callers-115/duration-owners/README.md).
ABCI allocation follows the existing shared guard writers and ABCI oracle
field windows. This does not identify a unique defining module or imply the
different callers share a single runtime value.

Mode byte +27 selects 0x83 or 0x93. Named mode includes `err_duration`,
`first_err_time`, `last_err_time` as immediate stores. The first value
is 0xcb and byte-swapped bits from +0. Nonzero dwords at +8 and +20
select time formatting. The first nil path writes 0xc0 inline and the
last uses a separate helper. See [duration wire evidence](../RE-015-spot-mark-callers-115/duration-wire/README.md).

## Build and comparison

[guard.rs](guard.rs) adds an owned serializer root to the previous inferred
Duration(f64) and two optional chrono NaiveDateTime fields. A control in
the same build reproduces the 704-byte borrowed STT_FUNC hash, relocation
positions and #115 comparison at 0x2d4ede0, reached from the named ABCI
funding field at 0x2ce8360. The 704-byte and 3-byte instances receive
no new credit.

Two independent builds produce one [964-byte symbol](bodies.bin) for two
placements. [comparison.json](comparison.json) retains raw differences,
call edges, FDEs, helper hashes and masks. Raw agreement is 912/964 and
925/964 respectively. All 1824/1824 bytes outside 26 PLT32 displacements
agree. Each call has a four-byte field, addend −4 and verified destination.
Both qualify, neither is raw equal. Negative controls swap the two call
lists, shift each start, truncate each target and flip one bit separately
in every byte. No LSDA. CFI is compared after the 12-byte FDE prefix.
Replay tolerates compiler symbol hash suffixes and source CIE distance.

Nil and reserve helpers agree outside RELA. Both string collectors are
325 vs 337 bytes. Their calls to 0x25e8bf0 and 0x41c6610 are checked,
but formatting dispatch, downstream relocations, vtables, full unwind,
original build options and whole-ELF identity remain open. No helper
credit, execution or gate change. Next isolate the collector's indirect
formatting calls.

## Replay

Run at repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and Rust/Cargo 1.95.0 (59807616e, LLVM 22.1.2).
Stock offline RE-006 orderbook-twap-writers lock, ThinLTO, checked
overflow, opt-level 3 and 16 codegen units.

```sh
p=research/work-items/RE-001-node115-residual-guard-owned
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i15c work/i15d; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "$d"
done
# Registration after review
python3 "$p/check.py" work/i15c --register
make catalogue
make verify catalogue-check
```
