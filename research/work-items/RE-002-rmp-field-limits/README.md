# RE-002 · MessagePack numeric field selectors and return layouts · #3929

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored-crates dependency. Base revision c682130303.
Can the five unmatched 705-byte rmp-serde readers from
[Wave 3](../RE-002-i3929-harness-same-extent-wave3/) be reproduced with
published code and Serde's derived field identifiers? Can the 707-byte
[earlier candidates](../RE-002-i3929-harness-same-extent-census/) be
explained by the layout of the error return?

Four replacements give 2,655/2,824 raw bytes (previously 2,590) and
2,608/2,608 bytes outside object relocation fields. No new windows.
Five independent reproductions have the same compiler body hashes as
[batch 01](../RE-002-node115-harness-rematch-01/) at 0x33ec3f0 and
0x3406ed0 and [batch 03](../RE-002-node115-harness-rematch-03/) at
0x341a710 and 0x3471dc0, plus [batch 05](../RE-002-node115-harness-rematch-05/)
at 0x349ca30. These five registrations are preserved.
The tables below compare all nine with their original census candidates.

## Observations

Each interval in the first table is a complete .eh_frame FDE in .text, in linked ELF VAs
with an exclusive end. Each compiler counterpart is a complete executable
STT_FUNC. Counts are raw equal bytes out of 705. All five readers agree with
the target on 661/661 bytes outside the eleven four-byte relocations per reader.

| Start | End | Field limit | Probe | Wave 3 | Here |
| --- | --- | ---: | --- | ---: | ---: |
| 0x1745250 | 0x1745511 | 4 | small | 664 | 671 |
| 0x341a710 | 0x341a9d1 | 21 | keys | 662 | 670 |
| 0x3471dc0 | 0x3472081 | 19 | keys | 662 | 670 |
| 0x347f020 | 0x347f2e1 | 59 | keys | 662 | 670 |
| 0x349ca30 | 0x349ccf1 | 22 | keys | 662 | 670 |

The last four Wave 3 comparisons used the three-field specialization.
The target compares or loads its limit at offsets 98, 100, 175, 177, 290,
411, 596 and 598. The positive fixint path clamps a field number to this
limit, giving the unknown index for larger inputs. See the independently
traced [exchange path](../RE-009-abci-binary-context-115/numeric-keys.tsv)
for 0x347f020. The first comparison already had limit 4, but the Boolean
case at +616 used separate false and true blocks where the target uses a comparison with
0xc3 and sete. Reversing the probe context at the same limit fails at
+617–621 and +623–624 for every reader. The adjacent field counts, a
one-byte shift of the target and a flipped first byte also fail for each.

The two builds of each probe agree on extracted readers, tables, error
data, CFI and visitor objects. The five 705-byte bodies in bodies.bin
are direct compiler output. The raw total rises from 3,312 to 3,351 of
3,525 bytes. None is fully raw-equal. Only R_X86_64_PC32 and PLT32 fields
from the objects are excluded by byte_progress.compare. No target-derived
values were written into the candidate bytes. records.json gives both
body hashes, raw offsets, full relocation lists, controls and FDEs.

### Return layouts

Each of these separate .text FDEs and complete compiler functions is
707 bytes. The earlier candidate put the result discriminant at +0 and
error payload at +8. Both failure paths in the target write the error
at +0 and tag 2 further into the returned object. A derived record with
u64 words, a u16 array and a bool produces this layout. The bool's invalid
value 2 as an error niche is an inference about the target. In the layout
probe the parameter is the offset of that byte, in decimal.

| Start | End | Offset | Earlier raw | New raw | Outside 16 relocations |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x33ec3f0 | 0x33ec6b3 | 42 | 632 | 657 | 643/643 |
| 0x3406ed0 | 0x3407193 | 34 | 632 | 657 | 643/643 |
| 0x343fe30 | 0x34400f3 | 52 | 632 | 657 | 643/643 |
| 0x34889f0 | 0x3488cb3 | 62 | 632 | 657 | 643/643 |

Moving the flag offset two bytes in either direction fails precisely
at +483 and +555, the two store displacements. Shift and bit-flip controls
also fail. At 0x347c060 (42) and 0x34342e0, 0x3455880, 0x346dd00 (34),
the same compiler bodies qualify but the visitor addresses differ. The
first address per layout is the comparison representative. The other
four remain witnesses only in this packet, with their own relocation
destinations. Their separate batch 01 entries are unchanged.

### Operand and unwind checks

* At +20 (layout +24) each jump table gives the same 33 case offsets as the compiler
  table's PC32 addends minus their entry offsets. Every case stays inside
  its own FDE. At +557 (layout +473) the entire 24-byte error record agrees, including
  the length and kind. The target RELATIVE pointers 0x640e300 → 0x4801dc
  and 0x64622f0 → 0x7930c4 resolve to the compiler's 27-byte
  `failed to fill whole buffer` string.
* The nine direct calls per 705-byte reader include two to visit_i8. The layout readers each have 14 calls to 12 destinations. All 136
  distinct callee FDEs including the uncredited witnesses match their own referenced Serde visitor symbols
  outside the visitors' object relocations. These are evidence only.
  No additional helper or twin registrations are made.
* All reader FDEs lack an LSDA and agree on CFI instructions after
  stripping trailing DW_CFA_nop padding. CIE placement and the remaining
  exception metadata are outside this comparison.

## Reproduce

From the root on Linux x86-64 with the cached locked crates, rustc 1.95.0,
Python 3.12.3 and pyelftools 0.33, use fresh target directories. Neither
the probe executables nor captured binaries are invoked.

```sh
p=research/work-items/RE-002-rmp-field-limits
python3 "$p/prepare.py"
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for v in keys small layout; do
  for i in a b; do
    export CARGO_TARGET_DIR="$PWD/work/key-$v-$i"
    if [ "$v" = layout ]; then export CARGO_TARGET_DIR="$PWD/work/l$i"; fi
    cargo +1.95.0 build --manifest-path work/$v/Cargo.toml --release --offline --locked --target x86_64-unknown-linux-gnu
  done
done
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
python3 -c 'import elftools; print("pyelftools",elftools.__version__)'
sha256sum artifacts/node/115/hl-node work/keys/Cargo.lock work/{keys,small,layout}/lib_rmp/src/lib.rs
python3 "$p/check.py"
sha256sum "$p"/{records.json,bodies.bin}
python3 "$p/register.py"
python3 -m unittest tests.test_audit_i3929_harness_same_extent_wave3_115 tests.test_audit_i3929_harness_same_extent_census_115
make verify catalogue-check
```

The compact build and comparison results are in offline.log. To regenerate
the outputs use check.py --write, then register.py --apply and make catalogue.
Registration replaces five existing inline IDs in place and preserves
the earlier comparisons under prior_candidate.

## Interpretation and limits

prepare.py reuses the [locked any_inner workspace](../RE-002-node115-rmp-serde-any-inner-census/harness/)
and its license inventory in the parent packet. All three probes use rmp-serde
1.3.0, rmp 0.8.14, serde 1.0.229 with derive and tikv-jemallocator 0.6.0,
release opt-level 3, overflow checks and ThinLTO with default CGUs.
The small library exercises only derived fixed-field records. The keys and layout
libraries add records to the original workload. This experiment establishes
a sufficient build context. It does not isolate a unique optimizer pass,
source version, fork delta or original crate graph. The u64 fields and names
are probe inputs. The numeric selectors alone cannot identify their enclosing
records or prove the snapshot schema.

No gate change. Remaining work includes the visitors' downstream formatters,
data and vtables, caller identities, whole-program linking and unmeasured
functions. Next establish the actual visitor types behind the repeated
layouts from their Expected formatters before considering separate credit.
