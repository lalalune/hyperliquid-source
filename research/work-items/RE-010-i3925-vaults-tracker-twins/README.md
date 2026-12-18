# RE-010 #3925 | SubAccountTracker byte sequence twins

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 9ec901fb6b. Can the two outstanding 903-byte decoder
rows from RE-001-i3925-vaults-owner-ledger be compiled and placed?
Only the two complete visitor FDEs are claimed.

## Replay

Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, GCC 13.3.0 driver,
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7. From the repository root,
use fresh target directories. Nothing built here may be run. The
foundation harness declares six external jemalloc functions. Its normal
build skips linking. For unwind analysis link.sh retains post-LTO ELF
objects and lets the linker leave these symbols unresolved. The checker
requires all six undefined symbols. The linked file is only a static
layout for checking extents and unwind, with no allocator implementation
claim. Saving every LLVM temporary exhausted disk on the initial attempt.

```sh
set -e
p=$PWD/research/work-items/RE-010-i3925-vaults-tracker-twins
d=research/work-items/RE-001-node115-foundation-seqmap-json-visitors
for packet in "$p" "$d"; do (cd "$packet" && sha256sum -c MANIFEST.sha256); done
out=$PWD/work/replay-tracker-twins
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0
export RUSTFLAGS="-C symbol-mangling-version=v0"
for i in 1 2; do
    export SAVE=$out/b$i/retained
    mkdir -p "$SAVE"
    cargo +1.95.0 rustc -p seqmap_json_visitors --bin seqmap_json_visitors \
        --manifest-path "$d/harness/Cargo.toml" --release --offline --locked -j 3 \
        --target-dir "$out/b$i" -- -Clinker-flavor=gcc -Clinker="$p/link.sh"
done
python3 "$p/check.py" "$out/b1" "$out/b2" >"$out/replay"
cmp "$out/replay" "$p/offline.log"
```

Use --write to regenerate records.json and binaries, --register for
tools/vaults_registry_i3925.py and make catalogue for derived files.

## Evidence

All coordinates are ELF VAs. The same Rust STT_FUNC and its FDE have
length 903 in both builds. The complete #115 FDE scan finds two matches
after excluding just the 23 explicit four-byte relocation fields. The
two target extents are disjoint. Each placed result occurs once.

| Direct E8 | Caller | Visitor range | Raw object | Placed |
|---|---|---|---:|---:|
| 0x18c2c56 | 0x18c1e80 | [0x1811450, 0x18117d7) | 813 | 903 |
| 0x4c0c1a4 | 0x4c0b3f0 | [0x47e8c70, 0x47e8ff7) | 815 | 903 |

The independent Rust schema in harness/l/src/exch.rs lines 51–54
derives Deserialize for user_to_sub_accounts then sub_account_to_master.
Both callers supply the 40-byte struct description and the expected
vtable. In contrast to the 882-byte RE-010-i3925-vaults-tracker-seq
candidate at 0x2f96470, this ThinLTO build of the larger JSON and
MessagePack harness reserves 0x118 bytes on the stack. In the error path
it saves the inner vector pointer before testing the length and uses it
again for deallocation. Several build inputs differ, so the cause of
the compiler change is unresolved.

Both bodies are zeroed together before destination selection. Each caller
reaches a pair of 2433-byte SeqMap readers. A call to the nested map drop
identifies the vector-valued field. The expected tables of the short
visitors below those readers each select a unique U8 reader among 395
masked hits. The two tables have the same method within each copy.
Reversing their selection changes offsets 121, 122, 296 and 297.

The caller and cleanup edges identify the invalid-length handler, two
drops, unwinder, allocator slot, panic paths and hashbrown locations.
All seven available helper bodies match outside their own relocations.
Of six value.rs line 1096 column 17 locations, exactly one is used by
other FDEs starting within 4096 bytes on either side in each region.
Eight neighbours select 0x642e2b8 and seven select 0x649cef8. Sharing a
location with neighbours is a layout inference made after inspection.
The other five choices in each region fail the raw comparison.

## Comparison and limits

object.bin holds the original 903-byte object section. For each zero
field the checker writes destination plus addend (-4) minus field VA,
with no masks on the result. records.json retains all symbol names,
offsets, relocation types, 14 bindings per copy, table and location
witnesses, target frames and unwind bytes. The CIE personality slot,
CIE distance, start and LSDA pointer are placed before frame equality.
Each LSDA comparison covers 52 bytes plus four following zeros, with
eight decoded call sites ending at +903. Shift, truncation, opcode
corruption, the other copy's bindings and a perturbation of each
destination are rejected. offline.log captures the checks.

Placement upgrades both RE-001-node115-l1-tracker-bytes entries from
3a5518c7df. Two physical windows, 1806 bytes, one specialization. No caller or
helper is counted again. Helper relocations, method bodies, external
binding, whole-component extents and identity remain open. No gate
change. Next compare the JSON readers at 0x1f368f0 and 0x1f70680.
