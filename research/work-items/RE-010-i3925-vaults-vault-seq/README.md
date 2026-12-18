# RE-010 #3925 | Vault MessagePack byte sequence visitor

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9ec901fb6b. Can the three existing serde-family-b comparisons
for Vault's byte sequence visitor be placed with all three spans hidden?
The unchanged RE-002-node115-serde-family-b Rust workspace supplies
the independent derive in harness/l/src/trackers.rs. This tests the
SeqDeserializer path over copied u8s using the rmp_serde error type.

## Reproduce

From the repository root, Linux x86-64, rustc 1.95.0 (59807616e),
LLVM 22.1.2, GCC 13.3.0 driver, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7. Use a fresh output path. The locked profile has ThinLTO,
overflow checks and opt-level 3. link.sh retains post-ThinLTO objects.
The link allows six unresolved jemalloc symbols and is used for static
inspection only. Neither the harness nor any captured binary is run.

```sh
set -eu
p=$PWD/research/work-items/RE-010-i3925-vaults-vault-seq
d=research/work-items/RE-002-node115-serde-family-b
for dir in "$p" "$d"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
out=$PWD/work/vault-seq
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C symbol-mangling-version=v0" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
for i in 1 2; do
    export SAVE=$out/b$i/release/deps
    mkdir -p "$SAVE"
    cargo +1.95.0 rustc -p family_b_bin --bin family_b_bin --features rmp,content \
        --manifest-path "$d/harness/Cargo.toml" --release --offline --locked -j 4 \
        --target-dir "$out/tmp$i" -- -Clinker-flavor=gcc -Clinker="$p/link.sh"
    ln "$out/tmp$i/release/family_b_bin" "$SAVE/../family_b_bin"
done
python3 "$p/check.py" "$out/b1" "$out/b2" >"$out/replay"
cmp "$out/replay" "$p/offline.log"
python3 -m pytest -q tests/test_serde_family_b_115.py
```

Use --write to regenerate records.json, object.bin and placed.bin.
Use --register to replace these three rows via tools/vaults_registry_i3925.py
and run make catalogue. Each retains its previous candidate.

## Observations

Both builds have identical linked bytes and reproduce the prior object
hash. The full STT_FUNC and FDE lengths agree. Masking exactly 59 four-byte
relocations gives three hits. Each placed body has a single unmasked hit.
These are disjoint half-open ELF VA ranges. Helper counts compare bodies
outside their own relocation fields.

| Caller FDE / direct call | Visitor | Object equal | Placed equal | Helpers |
|---|---|---:|---:|---:|
| 0x1aec430 / 0x1aecb64 | 0x17fc1c0..0x17fcbd8 | 2365 | 2584 | 14/14 |
| 0x3112830 / 0x3113b42 | 0x2f80510..0x2f80f28 | 2363 | 2584 | 13/14 |
| 0x498ca00 / 0x498d134 | 0x47d33a0..0x47d3db8 | 2362 | 2584 | 12/14 |

Each caller supplies the description `struct Vault with 13 elements`,
the expected vtable, invalid-length handler, panic slots and unwind
entry. The 2073-byte map reader and 2137-byte relationship reader share
different drops with the caller. Three map error paths in each region
use the same table. That table distinguishes the User to VaultUserState
u8 reader from 149, 157 and 143 matching map candidates. In the middle
region 0x35fc3b0 and 0x3618f00 use the same table but sign-extend the
input. Only 0x35fe840 matches the compiled u8 helper.

## Placement inferences and controls

The rules were developed after inspecting the original comparisons.
check.py zeros all three bodies before predicting destinations. It groups
readers by the 154-byte error helper, decodes vtable methods at +24 and
checks the exact expected strings. In the upper region two Time candidates
remain. Counting E8 byte patterns outside the erased spans gives 39 hits
for 0x4e36a50 against one for 0x4e4c610. Prefer the shared one. This
heuristic can count non-instructions and ignores indirect calls.

The initial 4096-byte radius around each start missed preceding references
to value.rs 1096:17. The closest preceding FDE starts were 4176, 4400 and
4176 bytes away. At 8192 bytes, 15, 15 and 14 neighboring FDEs respectively
agree on one location per region. The scalar next-element readers use this
location. For inlined error paths the search also covers FDEs starting
within 64 KiB of the f64 reader and requires the same error and overflow
destinations. These distances are layout assumptions.

Each of 19 distinct bindings per copy writes symbol or slot VA minus four
minus field VA at the object's initially zero field. records.json preserves
the offsets, symbols, types, targets and vtable evidence. Changing any
binding, switching copies, swapping String and User, selecting the other
Time, truncating, shifting or flipping an opcode fails. Each individual
field mutation passes the masked test and fails raw equality. The CIE and
FDE compare after placing the personality slot, CIE distance, start and
LSDA pointer. All 15 LSDA call sites are in range through byte 2584.
The 100-byte LSDA and four following zeros agree for each copy.

## Remaining gaps

7090 to 7752 equal bytes, +662 across three existing windows. Zero new
physical bytes. The middle map drop is 171 bytes versus 43 compiled.
Upper relationship and mode readers are 234 and 237 versus 136 and 143.
The target says `enum VaultSpotMode` where the harness uses VaultStatus.
These matches do not establish variant names, entire vtables, allocator
linkage, recursive helper equality or the component denominator. No gate
change. Next compare the 15139-byte caller 0x3112830 with its 15730-byte
counterparts, including the different map drops.
