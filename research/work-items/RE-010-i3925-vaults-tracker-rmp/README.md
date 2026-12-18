# RE-010 #3925 | SubAccountTracker MessagePack readers

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9ec901fb6b. Can both 8461-byte readers be placed using external
witnesses, including the two SeqMap specializations with the same masked
body? The existing RE-008-alt-exchange-book-records independent Rust
harness/l/src/exch.rs lines 51–54 derives Deserialize with one User to
Vec<SubAccount> map and one User to User map. Reuse its locked workspace
and the RE-010-i3925-vaults-visitors ELF and registry routines.

## Replay

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0. The locked profile uses ThinLTO,
opt-level 3 and overflow checks. Use the same checkout for both builds.
Static checks only. Neither executable is run.

```sh
set -e
base=research/work-items/RE-008-alt-exchange-book-records
d=research/work-items/RE-010-i3925-vaults-tracker-rmp
for p in "$base" "$d"; do (cd "$p" && sha256sum -c MANIFEST.sha256); done
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for i in 1 2; do
    export CARGO_TARGET_DIR=$PWD/work/v15/b$i
    (cd "$base/harness" && cargo +1.95.0 build -j 4 --release --offline --locked)
done
python3 "$d/check.py" work/v15/b1 work/v15/b2 >work/v15/replay.log
cmp "$d/offline.log" work/v15/replay.log
python3 -m pytest -q tests/test_alt_state_decoders_115.py::ExchangeBookRecords
```

Add --write to regenerate records.json and placed.bin. Add --register
to replace the two decode8 entries through the registry and run make
catalogue. The original candidates remain nested. The first build ran
out of disk during LLVM output and completed on retry after freeing
scratch space. The two final linked ELF files and inspected object data
agree. See offline.log for hashes, selection counts and negative controls.

## Observations

ELF VAs are half-open. The rebuilt STT_FUNC and FDE span 8461 bytes.
Exactly two node FDEs agree after masking the four bytes at each of 118
object relocations. Each placed body has only one raw hit.

| Node VA | Large caller | 222-byte caller | Raw before | Raw placed | Jump tables |
|---|---|---|---:|---:|---|
| 0x318db60..0x318fc6d | 0x2fd7260 | 0x3045eb0 | 8007 | 8461 | 0x6c2ad0 |
| 0x4c0b3f0..0x4c0d4fd | 0x4827e70 | 0x4890090 | 8008 | 8461 | 0x907a90 |

Both bodies are zeroed together for placement. The 47 distinct symbols
per copy use the first slot as their key in records.json. Each field
must start at zero in the compiled object. Write the signed displacement
to the chosen symbol, GOT slot or PLT entry plus the explicit addend
minus the field VA. Three tables begin at byte offsets 0, 900 and 972.
All 468 PC-relative entries per copy come from object label relocations,
land at decoded instruction boundaries and agree in both linked images.

Large callers supply error strings, the short-buffer record, decode.rs
locations at lines 621, 588 and 569, and tracker drops 0x302b000 and
0x48771a0. The 68-byte Result drops jump to those tracker drops at +5
and share the regional error cleanup. The 882/903-byte sequence visitors
0x2f96470 and 0x47e8c70 share the vector cleanup with the tracker drops
and point at the struct description immediately following the two keys.
The 8286-byte reader at 0x18c1e80 independently references the keys,
description, aligned constants and adjacent numeric GOT slots 0x64e28d0
and 0x64e28d8. Its body is excluded from credit.

Scanning every E8 in .text after erasure leaves two candidates per
extension, map and sequence field visitor, and two each for the outer
extension, bytes and string visitors. The corresponding tables name
"field identifier" or "struct SubAccountTracker" through 25-byte methods.
The 2433-byte pair reader template has 90 hits and four remain without
E8 references. In each region one calls the 180-byte map cleanup, the
other the 351/352-byte cleanup that calls the nested vector drop. The
User to User readers are 0x3059e70 and 0x4aa31f0. The vector-valued
readers are 0x312f760 and 0x49b8390. Reversing the assignments changes
12 bytes per copy, in the four fields at +682, +871, +2397 and +3611.
Wrong-copy placement, shifting or truncating the input, flipping a code
byte and perturbing each destination or table label separately also fail.

The linked CIE and FDE compare after placing the personality pointer,
CIE distance, start and LSDA reference. The personality slot 0x64efa28
resolves to raw-checked 0x5cad7b0. The LSDA span compares through +243,
including four trailing zeros beyond the encoded base at +240. All 39
call-site records decode in range and finish at +8461.

## Inference and remaining gaps

These rules were developed after examining both targets. Region order,
aligned key selection, contiguous strings, helper lengths, shared
locations and lower-reader drop shapes are layout hypotheses. The E8
scan includes unaligned hits and misses indirect calls. The source
locations have a different path length in the rebuild. The GOT/PLT and
vtable references establish destinations, leaving external binding and
full method and data equality open. Seven direct helper comparisons per
copy differ in extent or unmasked code, detailed in offline.log and
records.json. No helper, caller, unwind or data bytes count here. The two
existing disjoint windows gain 907 equal bytes, zero new physical bytes.
The component denominator and identity gate stay open. Next compare
the shorter 0x18c1e80 reader and the 903-byte sequence path with a build
that changes the inlining of the map and cleanup code.
