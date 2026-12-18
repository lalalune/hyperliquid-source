# RE-010 #3925 | Two 15730-byte Vault MessagePack readers

Vaults, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9ec901fb6b and the RE-010-i3925-vaults-vault-seq packet.
Can the derived 13-field Rust Vault in RE-002-node115-serde-family-b
also account for the two outer reader FDEs?

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e), LLVM 22.1.2 and GCC 13.3.0 driver. ThinLTO,
opt-level 3, overflow checks. Use fresh output directories. Static
comparison only. The link permits unresolved jemalloc symbols.
No captured or rebuilt executable is run.

```sh
set -eu
p=$PWD/research/work-items/RE-010-i3925-vaults-outer-rmp
s=$PWD/research/work-items/RE-010-i3925-vaults-vault-seq
d=research/work-items/RE-002-node115-serde-family-b
for dir in "$p" "$s" "$d"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
out=$PWD/work/vault-outer-rmp
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C symbol-mangling-version=v0" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4
for i in 1 2; do
    export SAVE=$out/b$i/release/deps
    mkdir -p "$SAVE"
    cargo +1.95.0 rustc -p family_b_bin --bin family_b_bin --features rmp \
        --manifest-path "$d/harness/Cargo.toml" --release --offline --locked -j 5 \
        --target-dir "$out/tmp$i" -- -Clinker-flavor=gcc -Clinker="$s/link.sh"
    ln "$out/tmp$i/release/family_b_bin" "$SAVE/../family_b_bin"
done
python3 "$p/check.py" "$out/b1" "$out/b2" >"$out/result"
cmp "$p/offline.log" "$out/result"
```

Use --write to regenerate object.bin, placed.bin and records.json.
Use --register for tools/vaults_registry_i3925.py and make catalogue.
The two builds must match including linked images. The saved JSON
comparison tolerates local anonymous symbol hash and LLVM suffix changes.

## Observations

|ELF VA [start,end)|3256-byte caller and site|1264-byte wrapper and site|Table base|Before placement|
|---|---|---|---|---|
|0x1aec430..0x1af01a2|0x1afa960 at 0x1afae12|0x27b6c90 at 0x27b6dc7|0x560690|14837|
|0x498ca00..0x4990772|0x4899630 at 0x4899ae2|0x5990870 at 0x59909a7|0x84b9bc|14843|

The 16-CGU rmp,content build of RE-010-i3925-vaults-vault-rmp
produced the 15139-byte middle copy with stack allocation 0x378.
The four-CGU rmp build produces 15730 bytes and 0x388. These are
two changed inputs, with no claim that either alone explains the
difference. The ReadRefReader any_inner STT_FUNC matches only these
two .text FDEs outside 109 PC32, 93 PLT32 and 35 GOTPCREL fields
per copy (14782 non-field bytes each). Both have four relative
jump tables at offsets 0, 900, 972 and 1872 from the indicated base.
All 482 entries agree with compiled instruction labels.

## Placement hypotheses and controls

Rules were selected after inspection. Zero both readers and the
15139-byte reader at 0x3112830 before prediction. The 3256-byte
caller and SubAccountTracker reader 0x18c1e80 supply common error,
panic and copy slots. Of three masked hits each for the 715-byte and
705-byte numeric helpers, only one pair has adjacent GOT slots.
Use the adjacent string key block between the short-buffer text plus
32 and the Vault title. The separate name literal comes from the
976-byte pretty writer 0x28ba160 or 0x4d7ea60. The 609-byte key
visitor did not supply that literal by RIP-relative reference.

Use helper regions [0x1690000,0x2e00000) and [0x47d0000,0x5c00000).
Eleven helpers per region have a unique masked hit without remaining
E8 references. The Boolean alternatives have 110 versus 1 and 114
versus 2 residual references. Choose the widely shared reader.
Unaligned E8 scans may include data or miss indirect calls. The
16-CGU sequence object selects one regional visitor 0x680 bytes past
invalid_length. Its previously placed bytes are unused. Four decode.rs
Locations come from the map reader. The 269-byte Vault drop must
reference the relationship and B-tree cleanup routines. Two local
drop symbols had identical spelling. The linked call and FDE pick
the 269-byte object, excluding the 260-byte alternative.

Apply destination + addend - field VA to each zero four-byte field
using 66 bindings per reader. Each placed body has one FDE hit.
Reject shifting, truncation, opcode change, the middle extent,
the other copy's bindings, each changed destination or table label,
the alternative Boolean and swapping User with Time (18 changed
bytes per copy). records.json retains the symbol, slots, bindings,
helper results, table labels, CIE, FDE and LSDA. Rebase CIE distance,
PC, personality and LSDA references. The 32-byte CIE and 84-byte
FDE match and the 296-byte LSDA matches with 47 call-site records
per reader. The personality slot resolves to 0x5cad7b0. Dynamic
relocations identify memcpy and _Unwind_Resume.

## Codegen control

Change one setting at a time in the same locked harness. Keep b1 from
the reproduction above. Use the same source path and the same CARGO_INCREMENTAL
and RUSTFLAGS settings. The four additional configurations are single
build controls. These comparisons mask only the object relocation fields,
do not count further windows and do not imply a unique build configuration.

```sh
for pair in '4 rmp,content' '8 rmp' '16 rmp' '16 rmp,content'; do
    set -- $pair
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$1
    dest=$out/$1-$2
    export SAVE=$dest/release/deps
    mkdir -p "$SAVE"
    cargo +1.95.0 rustc -p family_b_bin --bin family_b_bin --features "$2" \
        --manifest-path "$d/harness/Cargo.toml" --release --offline --locked -j 2 \
        --target-dir "$dest/tmp" -- -Clinker-flavor=gcc -Clinker="$s/link.sh"
    ln "$dest/tmp/release/family_b_bin" "$SAVE/../family_b_bin"
done
python3 "$p/control.py" "$out/b1" "$out/4-rmp,content" "$out/8-rmp" "$out/16-rmp" "$out/16-rmp,content" >"$out/control"
cmp "$p/control.log" "$out/control"
```

|CGUs|Features|Reader bytes|Sequence visitor bytes|
|---|---|---|---|
|4|rmp|15730|1819|
|4|rmp,content|15139|1819|
|8|rmp|15139|2782|
|16|rmp|15139|2584|
|16|rmp,content|15139|2584|

The 1819-byte and 2782-byte objects have no masked hit. The 2584-byte object
matches all three sequence visitors. At four and sixteen CGUs their bytes
are unchanged by content. Either enabling content at four CGUs
or increasing to sixteen without it yields the middle reader.
Only the four-CGU rmp-only combination matches the outer readers
among these five cases. The retained 16-CGU rmp,content control
is from the prior visitor build with four jobs.

## Results and limits

Placement upgrades the RE-001-node115-l1-vault-twin and
RE-001-node115-l1-vault-lockup entries from 3a5518c7df. The two
disjoint FDEs span 31460 raw-equal bytes for one specialization. No additional helper or data bytes counted. Of 40
Rust helper comparisons per reader, 39 agree outside relocation
fields. This build's sequence visitor is 1819 versus 2584 bytes.
The separate 16-CGU match does not establish a single build for the
combined family. VaultStatus variant names are a harness hypothesis.
Vtable contents, transitive helpers, allocation, link provenance,
whole-component extent and identity remain open. No gate change.
Next isolate which visitor calls are inlined in the 1819-byte build.
