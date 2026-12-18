# RE-010 #3925 | SubAccount MessagePack writers

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 0c6e1315a4. Can we distinguish the two copies of each
writer and recover every operand while all four bodies are hidden?
Static analysis only. No gate request or new physical coverage.

## Reproduce

Use Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2) and cargo 1.95.0. Run at repo
root with fresh output directories and cached locked crates. The prior
MIT harness uses serde 1.0.229, rmp-serde 1.3.0, impl-serde 0.4.0,
tikv-jemallocator 0.6.0, release opt-level 3, checked overflow and ThinLTO.
Only the compiler outputs are read. No harness or captured binary runs.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-sub-writers
d=research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize
for dir in "$p" "$d"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
for i in 1 2; do
  RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --offline --locked -j1 \
    --manifest-path "$d/harness/Cargo.toml" --target-dir "work/v26/s$i"
done
python3 "$p/check.py" work/v26/s1 work/v26/s2 > work/v26/replay.log
cmp "$p/offline.log" work/v26/replay.log
```

Use --write to regenerate placed.bin and records.json, --register to
replace only the four prior candidates via tools/vaults_registry_i3925.py,
then make catalogue. The two builds must agree including symbols, helpers,
frames and RELA records. Cross-path replay tolerates local symbol hashes
and unplaced source frame addresses and FDE bytes. The final frame bytes
are checked in full. The earlier bodies.bin slices must also match.

## Observations

All ranges are ELF VAs with exclusive ends. The STT_FUNC and .text FDE
sizes agree. Each unplaced writer has exactly two masked hits in .text.

| VA range | Caller FDE start | E8 sites | Raw before | Outside RELA | Raw after |
|---|---|---|---:|---:|---:|
| 0x366b850..0x366b9ec | 0x413fd30 | 0x414031f 0x414062e 0x41406c8 | 368 | 360 | 412 |
| 0x4d6df50..0x4d6e0ec | 0x52962f0 | 0x52968f1 0x5296c0e 0x5296ca8 | 369 | 360 | 412 |
| 0x366b9f0..0x366bcc6 | 0x413fd30 | 0x414029e 0x414042e 0x41404c8 0x41404fd 0x41406fd | 688 | 678 | 726 |
| 0x4d6e440..0x4d6e716 | 0x52962f0 | 0x529686f 0x5296a0e 0x5296aa8 0x5296add 0x5296cdd | 688 | 678 | 726 |

Each 412-byte writer has three PC32 keys n, s, m, eight PLT32 calls
and two GOTPCREL calls. The 726-byte bodies have ten PLT32 calls and
two GOTPCREL calls each. The mask covers four bytes per object RELA
only. Two independent builds give 2113/2276 raw and 2076/2076 outside
those fields. Each predicted destination D gives D minus field VA minus
four, replacing a zero object field. All 2276 bytes then agree unmasked
and each body is unique. The 24-byte CIE agrees and each 76-byte FDE
agrees after placing the CIE distance and initial PC. No LSDA.

## Placement inference and controls

The witnesses were selected after inspection of this image. The checker
zeros all four targets together. From each caller, the 412- and 726-byte
destinations are unique by length. The caller and a sibling share one
length writer, assigned to write_array_len. The other same-length writer
in that sibling supplies write_map_len. Select write_str and reserve
by length and require the latter also in the caller. Both siblings in
each region reference the same GOT slot. Separate references to each
one-byte key avoid relying on the SubAccount pretty JSON comparisons.

| Caller | Siblings | Key witnesses in n/s/m order | Length writer, two string sizes |
|---|---|---|---|
| 0x413fd30 | 0x367e750 0x367db10 | 0x36cc2f0 0x3671020 0x3673160 | 713, 1270, 532 |
| 0x52962f0 | 0x4d6f4d0 0x4d6f6c0 | 0x4d6f4d0 0x4d77470 0x4d737d0 | 735, 1201, 650 |

Crossing the two regional bindings still passes masking and yields no
exact hit. Each wrong field passes masking and fails raw comparison.
All non-field low-bit flips, mask shifts, one-byte target shifts and
truncations fail. records.json retains references, assignments, raw
frames, symbols, helper differences and controls. offline.log gives
object hash, raw count, outside count, field count, placed hash,
length and CIE/FDE sizes per target.

## Helper limits

Only the two reserve functions qualify outside relocations in this same
build. Seven direct helpers differ in extent. The 532-byte write_str at
0x41c6610 differs at +283, +287 and +288 even after masking. Recomparison
with the separate RE-002 rmp-encode-link and sort-reverse-link builds
gives full byte agreement at all ten direct destinations. No new credit.
Slot 0x64e4d08 is R_X86_64_RELATIVE to impl-serde to_hex_raw at 0x2eabb50.
Its vendor-census build has one masked hit, 338/398 raw and 338/338
outside 15 fields. Both alphabet references read 0123456789abcdef at
0x455d40. The other operands are observed only. No dynamic vtable call
is needed for these writer assignments. Transitive data and unwind
closure, whole-program layout and the component denominator remain open.
Next compare the two enclosing collectors at 0x413fd30 and 0x52962f0.
