# RE-010 #3925 | Vault MessagePack reader at 0x3112830

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9ec901fb6b. Can the existing serde-family-b-3112830 candidate
be linked using evidence outside the reader and all three Vault byte
sequence visitors? The RE-002-node115-serde-family-b workspace derives
Deserialize on the 13-field Rust Vault in harness/l/src/trackers.rs.
The reconstructed function is rmp_serde any_inner over ReadRefReader.
Only the 15139-byte reader changes registration here.

## Reproduce

Use the two build commands in [vault-seq](../RE-010-i3925-vaults-vault-seq/README.md)
from a fresh output directory, repeated here. Linux x86-64, rustc 1.95.0
(59807616e), LLVM 22.1.2, GCC 13.3.0 driver, Python 3.12.3, pyelftools
0.33 and Capstone 5.0.7. ThinLTO, opt-level 3, overflow checks. The link
retains six unresolved jemalloc symbols for static analysis. No executable
was run.

```sh
set -eu
p=$PWD/research/work-items/RE-010-i3925-vaults-vault-rmp
s=$PWD/research/work-items/RE-010-i3925-vaults-vault-seq
d=research/work-items/RE-002-node115-serde-family-b
for dir in "$p" "$s" "$d"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
out=$PWD/work/vault-rmp
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C symbol-mangling-version=v0" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
for i in 1 2; do
    export SAVE=$out/b$i/release/deps
    mkdir -p "$SAVE"
    cargo +1.95.0 rustc -p family_b_bin --bin family_b_bin --features rmp,content \
        --manifest-path "$d/harness/Cargo.toml" --release --offline --locked -j 4 \
        --target-dir "$out/tmp$i" -- -Clinker-flavor=gcc -Clinker="$s/link.sh"
    ln "$out/tmp$i/release/family_b_bin" "$SAVE/../family_b_bin"
done
python3 "$p/check.py" "$out/b1" "$out/b2" >"$out/result"
cmp "$p/offline.log" "$out/result"
python3 -m pytest -q tests/test_serde_family_b_115.py
```

Use --write to regenerate records.json, object.bin and placed.bin. Use
--register for replacement through tools/vaults_registry_i3925.py, then
make catalogue. The original comparison remains under prior_candidate.

## Observations

At ELF VA 0x3112830..0x3116353 the .text FDE and rebuilt STT_FUNC both
span 15139 bytes. Calls at 0x33ad8a2 in 0x33ad3f0 and 0x3760107 in
0x375ffd0 reach this entry. Both builds produce identical linked images
and reproduce the earlier object hash and relocation list. There is
one FDE hit after masking the 235 four-byte relocation fields and one
raw hit after placement. The four tables in .rodata at 0x69d6d4 plus
0, 900, 972 and 1872 have 482 entries total. All compare to compiled
instruction labels in both images. records.json retains offsets, labels,
symbol names and bindings by first slot index.

The CIE and FDE compare after placing the CIE distance, start, personality
slot and LSDA pointer. Slot 0x64efa28 resolves to the raw-checked
personality 0x5cad7b0. All 46 call-site records fit, ending at byte 15139.
The 292-byte LSDA and four following zeros agree. The memcpy GLOB_DAT
at 0x64df508 and _Unwind_Resume JUMP_SLOT at 0x64ee178 resolve by name.

## Inferences and controls

The placement rules were developed with the earlier census available.
check.py first erases the reader and all three 2584-byte visitors.
The 3256-byte caller supplies the short-buffer record, panic and cleanup
edges. The 15730-byte reader at 0x1aec430 independently supplies common
field diagnostics, the name key and numeric visitor slots. The remaining
keys follow the short-buffer text and Error contiguously, terminating at
the Vault description. The expected vtable precedes its string record
by 32 bytes. The 2073-byte map and 2137-byte relationship helpers supply
separate drops, and the map supplies four decode.rs locations.

A search among masked helper hits in the assumed middle compilation
region [0x2e00000,0x47d0000) leaves a single candidate without residual
E8 references for each of ten helpers. The field and outer error tables
describe field identifier and struct Vault respectively. Two Boolean
readers share the short-buffer and numeric slots. The one with 108
residual E8 patterns wins over the one with one. Unaligned byte patterns
can overcount calls and omit indirect calls. For the erased visitor the
two other parents at 0x1aec430 and 0x498ca00 both use a sequence visitor
0x680 bytes after invalid_length. The same distance selects 0x2f80510.

Place 66 bindings into zero object fields as destination plus explicit
addend minus field VA. Insert only this rebuilt reader into the erased
image and rerun the three visitor predictions. All four bodies compare
without a mask. The visitor has zero masked hits during erasure and is
checked separately after placement. The other two parent extents fail
the length test. Shifting, truncation, an opcode change, each changed
binding or label, the alternate Boolean and swapping User and Time all
fail. The latter changes 24 bytes across six fields.

## Results and limits

14223 to 15139 equal bytes, +916, zero new extent. The visitor packet
owns the other three comparisons. Of 40 Rust helpers, 34 agree outside
their relocation fields. The status reader is 509 versus 549 bytes, map
drop 43 versus 171, tree drop 849 versus 139 and Vault drop 269 versus
367. Error and Result drops differ within equal 56 and 66-byte extents.
The 66-byte target branches to Vault drop at 0x30253c0, then uses an
address adjustment where the rebuild loads a pointer. These differences
remain gaps for this build. Full vtables, library bindings, allocation,
recursive helper identity and component extent remain open. No gate
change. Next test a second B-tree teardown user for the 15730-byte pair
and inspect the 209-byte IO cleanup called at the two shorter drops.
