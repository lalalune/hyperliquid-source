# RE-007 #3916 · SpotClearinghouse binary sequence readers

Risk, node #115, Linux x86-64. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline dd2f2e06a8. Can one Rust declaration reproduce the two
14-field visitors, including their different teardown paths? Both complete
FDEs qualify. No helper credit or gate change.

## Observations

All ranges use ELF VAs and exclusive ends. [offline.log](offline.log)
records the call sites, bytes, unwind rows, data and helper comparisons.

| Visitor | FDE | LSDA | Caller and direct call |
|---|---|---|---|
| 0x18689f0..0x1869b5b | 0x10893a8 | 0x1a6088 | [0x197a6c0,0x197ea63) at 0x197add4 |
| 0x2ff0360..0x2ff154b | 0x11c5544 | 0x296ec0 | [0x31b5450,0x31b9838) at 0x31b5b64 |

Both reserve 0xbc8 bytes at +0xa. The expectation at +0x22 points through
0x641f370 or 0x6464940 to `struct SpotClearinghouse with 14 elements`
at 0x5cba85 or 0x796322. The initial length error and byte visits at
+0xa6 and +0x18c agree on SpotMeta followed by a sequenced map.
The comparison follows all 14 field visits through their Expected vtables,
including the last eight behind next_element_seed.

* At +0x78e and +0x80c the 150-byte seeds 0x233f760 and 0x3b70710
  expect an option. The parent compares a word at stack +0x2b8 against 2
  at +0x7a3 and +0x821. Equality jumps to +0xeff and +0xf79, passing
  index 6 to invalid_length. The first parent copies 16 bytes to output
  offset zero at +0xe98. The field order and offsets agree with the
  [exchange serializer](../RE-010-i3919-exchange-spot-serialize/).
* Fields 9 and 12 have expectations `struct BucketCounter` and
  `tuple struct PortfolioMarginReturns`. The final expectation is
  `struct SettledOutcomeHistory`. The first parent copies 0x360 bytes
  to +0x10, the user map to +0x370 and 0x118 bytes to +0x3b8.
* On error the first calls 0x2470e10 at +0x51b. The second walks
  the tree inline, calling 0x390e190 at +0x5b6. Both test for zero
  after adding 17 to the table allocation size, branching at +0x570
  and +0x5f6 before the indirect free via 0x64df4a0.

## Reconstruction and controls

[run.sh](run.sh) takes a temporary copy of the MIT
[RE-001 harness](../RE-001-node115-foundation-bytes-visit-seq-cgu/harness/).
Field 6 is a required sequence position whose type is Option<Token>.
We remove its serde default, reuse BucketCounter and model the portfolio
returns as a newtype over the earlier map hypothesis. The type of its
contents remains uncertain. The probe tests 14 offsets, the 0x5f0 stride,
empty and truncated bin inputs and every first byte with and without
a suffix. Each byte is rejected at SpotMeta. The later accesses are
static evidence. No successful round trip or general map decoder is claimed.

The original 16-unit harness emitted 4443 bytes for the first visitor.
A full ThinLTO probe requiring native_token at import limit 75 reached
4459 bytes but had 64 outside-field differences, localized to the table
free. Enabling hashbrown 0.15.2's allocator-api2 feature restored the
zero-size guard and removed those differences. See also the independent
[SeqMap findings](../RE-001-node115-foundation-seqmap-bin-visitors/).
The lock uses the [vendored allocator-api2 0.2.18](../RE-008-node115-serde-json-newtype-variant/harness/vendor/allocator-api2-0.2.18/).

The smaller replay compiles [entry.rs](entry.rs) and [root.rs](root.rs)
with the same source modules and allocator, 16 units, overflow checks,
opt-level 3, ThinLTO and LLVM import limit 75. Retaining the owning
Date/AddCrossScaledVlm iterator selects the inline tree path. These are
sufficient build conditions. Original flags and source names are unknown.

| Start | Source offset | Raw equal | Outside RELA | Placed | LSDA rows |
|---|---:|---:|---:|---:|---:|
| 0x18689f0 | 0 | 4116/4459 | 4079/4079 | 4459 | 44 |
| 0x2ff0360 | 4459 | 4244/4587 | 4207/4207 | 4587 | 45 |

Each body has 95 four-byte PC32, PLT32 or GOTPCREL operands. The verifier
checks zero placeholders, addend -4, 40 distinct symbol bindings per
visitor, S+A-P placement and byte equality. It requires exact repeat
builds and compares CIE, CFA, personality, LSDA, sites, types and filters.
The two object bodies are stored separately in [bodies.bin](bodies.bin).
[records.json](records.json) retains original symbols. Across runs we
check symbol paths and the alias pattern using the [ReferenceOracle
comparison](../RE-007-risk-reference-oracle-bin/), allowing compiler IDs
to vary. No other record fields are normalized. A flipped low bit at every
position, both one-byte shifts and each destination incremented by one
are rejected by placement. The mask by itself accepts the 380 in-field
changes per body. Serde and hashbrown Location suffixes, lines and columns
match. Path lengths differ, 60 vs 64 and 75 vs 69 respectively.

## Helper limits

52 of 60 direct comparisons qualify. ThinLTO can leave multiple local
copies. The comparison takes a definition in the caller's unit when
present, otherwise requiring identical alternatives. It checks 16 calls
between these helpers. The two 604-byte Default controls 0x17fbf60 and
0x2f802b0 use the repository's named GOTTPOFF IE-to-LE rewrite at +19
with thread offset -1104. Neither parent has a TLS rewrite.

| Open helper | Built | Target |
|---|---:|---|
| SpotMeta drop | 1343 | 0x189e820, 1908 and 0x30266a0, 1994 |
| Daily map drop | 849 | 0x2470e10, 849 with 14 outside differences |
| Daily map dying_next | 958 | 0x390e190, 938 |
| User map bucket drops | 154 and 248 | 0x22fa010, 266 and 0x3d82250, 362 |
| PortfolioMarginReturns drop | 110 | 0x18a6950, 202 |
| Pending contract map drop | 39 | 0x1879b50, 155 |

Next compare the nested SpotMeta drops and the user bucket layout.
Transitive helpers, allocator implementation, data and whole-ELF linkage
remain open.

## Reproduce

Run from the repository root with rustc and Cargo 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Only the probe tests execute.

```sh
p=research/work-items/RE-007-risk-spot-clearinghouse-sequence
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/spot-clearinghouse-sequence.log
cmp "$p/offline.log" work/spot-clearinghouse-sequence.log
python3 -B "$p/register.py"
make verify catalogue-check
```
