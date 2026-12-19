# RE-001 #3929 · JSON row and vector cleanup

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2911f2cf6a. Foundation allocation, rust-core dependency. Which
empty-attribution S3 extents destroy a Result containing a JSON error?

## Evidence

ELF VAs, exclusive ends. [offline.log](offline.log) lists all 26 checked
call sites. [census.json](census.json) records their parent bounds, hashes,
other edges, raw target bytes, compiler symbols, operand fields and unwind
records. Each caller reaches 0x3ef3560 and the I/O destructor 0x3f38b20.
The verifier decodes forward from each parent FDE start with Capstone.
This is a positive caller sample, not an exhaustive indirect call search.

| FDE start..end | Caller | Success layout inferred from destruction |
|---|---|---|
| 0x3f25470..0x3f25596 | 0x3f55a50 | map +24, 40-byte rows, dying_next 0x39077c0 |
| 0x3f25630..0x3f2572e | 0x3fbe210 | vector, stride 328, drop +16 via 0x3d8e910 |
| 0x3f25c50..0x3f25d56 | 0x4029300 | tag at zero, map +16, 48-byte rows |
| 0x3f297d0..0x3f298d6 | 0x40d4800 | same layout, same dying_next 0x3904b80 |
| 0x3f2c9e0..0x3f2cade | 0x3fc6850 | vector, stride 352, drop +16 via 0x3d85960 |
| 0x3f2ff10..0x3f30033 | 0x3fc1750 and 0x3fcca40 | vector, stride 272, tag 2 skips cleanup |
| 0x3f32560..0x3f3265e | 0x3f52b80 | address then vector +24, stride 352 |
| 0x3f32660..0x3f32786 | 0x3f56be0 | map +24, 48-byte rows |
| 0x3f367a0..0x3f368c9 | 0x3f73bf0 | tag +64, map +104, 96-byte rows |
| 0x3f37010..0x3f37136 | 0x3f77440 | map +16, 48-byte rows |

The error paths read a boxed code, free the message at tag zero when
nonempty, pass the tag-one payload to 0x3f38b20 and free 40 bytes.
All ten STT_FUNC names resolve to core drop_in_place for a Result with
serde_json::Error. The payload models are inferences. The code only
constrains fields used for destruction.

The [JSON reader probes](../RE-001-node115-foundation-json-book-pairs)
previously compared 0x3f25630 and 0x3f2c9e0 as supporting helpers.
Fresh builds also supply the pair cleanup at 0x3f32560. Its parent
calls 0x3fc6850 at 0x3f52dbb and loads a different vector offset in
cleanup. Removing the address gives an equal-length mismatch.
The [order reader paths](../RE-006-json-orders-1ebf600) connect the two
callers of 0x3f2ff10 to Perp and Spot slabs. Both reach this same cleanup.
The two vector fields in a present slot free multiples of 8 and 32.
The latter tests the high-bit niche before testing zero.

[maps.rs](maps.rs) uses the repository L1Map and layout representatives.
The [tracker reader](../RE-002-node115-vendored-p16-json-readers)
supplies the optional scalar lead. Its two nested readers 0x4029300 and
0x40d4800 both call 0x3904b80. Tag 2 selects the error. A map at the
same offset alone does not imply this tag, as 0x3f37010 shows.

## Comparison and limitations

Ten full FDEs, nine distinct unlinked bodies. The tracker pair shares
one source offset. No raw-identical functions. 2506/2756 raw bytes,
2488/2488 outside 67 four-byte PLT32 or GOTPCREL fields with addend -4.
Only those fields are masked. The comparison checks each signed target
displacement, the compiler symbol role and the two relative GOT entries
0x64df4a0 to 0x635de30 and 0x64df4c0 to 0x1680cab. It checks the resume
PLT address 0x63f0a50. No independent link or dynamic resolution claim.
CIE and CFI, personality by name and LSDA match after resolving link-time
pointers with unwind_compare_115. Shifted windows, changed ranges and
exception tables, one bit per stable byte and one bit per operand byte
are rejected. The latter require destination checks beyond byte masking.

The vector probes also match the I/O helper outside relocations. In the
map probe its body is 170 versus 206 bytes. Delayed Action uses a 45-byte
unwind hook versus 4365 bytes. Transaction destruction is 1049 versus 748.
The 40-byte row iterator is 958 versus 938. The 48-byte version differs
at equal length 938. Nested ring and tree calls reach 0x458c6e0 and
0x393a200, with helper lengths 294/262 and 1920/1920 and stable differences.
No helper credit. Indirect I/O drops, original payload types, recursive
closure, data and vtable placement and whole-ELF identity remain open.
No gate change. Next resolve the tree branch order in the 64-byte row
sibling 0x3f36c40. Its two-unit build is 298 versus 304 bytes. The
16-unit build of 0x3f367a0 also misses at 193 versus 297.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU
c++filt 2.42, rustc 1.95.0 (59807616e). The two existing locked
row harnesses supply vendored dependencies. ThinLTO with overflow
checks, 16 codegen units except the two-unit nested map. The map
probe uses a no-op linker. No Rust probe or captured executable runs.

```bash
p=research/work-items/RE-001-node115-json-row-result-drops
bash "$p/build.sh" work/rows-a
bash "$p/build.sh" work/rows-b
python3 -B "$p/census.py" work/rows-a work/rows-b >work/rows.log
cmp "$p/offline.log" work/rows.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
python3 -m pytest -q tests/test_fde_extents.py tests/test_register_census_delta.py tests/test_byte_window_overlaps.py
make verify catalogue-check
```

For regeneration append --write to the census invocation and --register
to register.py, then run make catalogue. The verifier checks duplicate
object bytes for all 44 local compilation units before selecting bodies.
