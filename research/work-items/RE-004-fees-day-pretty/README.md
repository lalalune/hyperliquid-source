# RE-004 #3913 — Do the daily fee records share a pretty JSON rate writer?

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree c7571fdad16640f50c6e88390b66b28d0e509279. Static only.
Two dependency FDEs qualify after binding relocations. Both first-party
serializers remain unequal in length. No progress gate requested.

## Evidence

All ranges below are ELF virtual addresses with exclusive ends. The census
checks the image digest, resolves the FDEs and records the full target and
object bodies, xrefs, boundaries and hashes. Direct parents come from a .text
E8 displacement scan with a Capstone pass over each candidate caller.
The scan does not cover tail calls or indirect users.

| Range | Inferred role | Object / target bytes | Raw equal | Fields |
|---|---|---:|---:|---:|
| 0x5078020..0x50780c9 | serde_core map entry for FeeRateMap | 169 / 169 | 148 | 6 |
| 0x50793a0..0x5079485 | serde_core map entry for Option<DayRates> | 229 / 229 | 205 | 7 |
| 0x5497eb0..0x54981e5 | DayRates | 797 / 821 | unequal extent | none masked |
| 0x5499f70..0x549a427 | DayParent | 1211 / 1207 | unequal extent | none masked |

* At 0x5497f3b and 0x5497f91 the b and n keys reach 0x5078020 with
  addresses at offsets 0 and 32. Two packed comparisons per field skip a
  map only when all four doubles compare equal to zero. The e path uses
  0x510d230 then 0x4fcd9a0 with the address at +64. The latter is consistent
  with chrono date formatting. The serializer at 0x5499f70 uses keys r, b,
  t, s. Its r also calls 0x5078020 at 0x549a0c0. The other two callers are
  0x5496540 and 0x5496d10. Key VAs and individual call sites are in census.json.
* Both entry functions call 0x510d230, check the compound tag, grow through
  0x5963a10 when fewer than two bytes remain, and append 3a 20. The rate
  entry copies two 16-byte blocks and passes the serializer and stack copy
  to 0x543c650 in RDI and RSI respectively. The success path sets byte +32.
* At 0x549a178, t goes through 0x50793a0. That entry checks the dword
  at +64 (`41 83 7e 40 00 74 16`). A nonzero value calls 0x5497eb0 at
  0x50793eb. Zero emits null (`c7 04 30 6e 75 6c 6c`) with a separate
  four-byte capacity check. The parent itself tests +104 and skips an
  absent t. The entry's null branch therefore does not imply a null key
  appears in the enclosing object.

## Reproduce

From the repository root, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0
(59807616e), Linux x86-64. Only the independently built Rust tests run.

```sh
p=research/work-items/RE-004-fees-day-pretty
bash "$p/build.sh"
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `python3 "$p/census.py" --write` to regenerate bodies.bin and census.json.
The build uses the existing RE-004-node115-token-info-writers/harness
Cargo.lock offline in two target directories under work/fees-day-pretty.
Only serde 1.0.229, serde_json 1.0.154 with raw_value, chrono 0.4.38 and
tikv-jemallocator 0.6.0 are direct externs of daily.rs. The fee model follows
the MIT RE-004-node115-fee-day-parent-owned-rmp types. The explicit
serializer-first tuple boundary models the observed ABI. The source names,
array versus tuple zero checks and LLVM thresholds are reconstruction
choices. They do not establish the original manifest or build flags.
The script uses opt-level 3, overflow checks, ThinLTO, 16 CGUs, inline
threshold 250 and cold threshold 120. It compares whole post-LTO STT_FUNC
sections, including symbol and relocation consistency across builds.

The two dependency bodies have 353/398 raw bytes equal, zero raw-equal
functions and two relocation-qualified functions. Only 4-byte PC32, PLT32
and GOTPCREL fields with addend -4 are placed. The replay uses the MIT
RE-004-node115-stake-discount-json-pretty ELF and relocation checks, pins
direct destinations to FDE starts, compares the 40-byte panic text at
0x91c251 and checks the Location at 0x64a1eb8 (serde_json/src/ser.rs,
664:42, RELATIVE path pointer). GOT 0x64df730 resolves to 0x1680e60.
The 24-byte CIE and FDE program match with only the CIE and initial PC
references excluded from the FDE comparison. Flipping the low bit at each
of 398 target byte positions is rejected. Three Rust tests cover zero and
signed zero, absent and present dates, leap day, individual rate lanes,
subnormals, infinities, NaN, layout and key order. These are model controls.

## Open

The parent functions have complete unequal bodies retained without alignment
credit. No CFI equality is claimed for those functions. The inlined error
and tag paths still need work. In particular, the rebuild reloads the tag
at the second DayRates field where #115 carries AL. The separate tuple
writer is 553 versus 2032 bytes at 0x543c650. Next compare its four
serialize_element calls against the unrolled float writer. Call binding
does not prove helper implementations. Key, reserve, date, number, panic
and allocator implementations, path prefixes, whole-image placement,
indirect users and any vtables remain outside this claim. The copies at
0x258e860, 0x4667920, 0x259a340 and 0x465f420 have different destinations
(offline.log). No copies or additional callees receive credit.
