# RE-005 #3929 · Which copies supply the eight calls in three vote readers?

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference f76d25817e. Static Rust comparison. No gate change.

## Evidence

The [relocation survey](../RE-005-node115-serialization-relocation-fields/)
held these three windows because demangled names predicted the wrong
callees seven times. The [earlier tuple build](../RE-005-node115-serialization-vote-triples/)
got the callers but its group, scalar and address helpers had lengths
338, 224 and 99. The [two map builds](../RE-005-node115-serialization-joint-limbs/)
covered the proof and QC paths separately. This build also joins the
timeout row and timed suffix to the very same group and scalar symbols.

[trace.py](trace.py) scans the 135,313 indexed FDE starts by exact extent
and every fixed byte of each new object section. Addresses below are
link-time ELF VAs, ends exclusive. Decimal offsets name operand starts.

| Object role and FDE | Unplaced raw bytes | Outgoing fields used for placement |
| --- | ---: | --- |
| Proof row 0x542bfd0..0x542c28e | 693/702 | +25 address, +86 and +212 group |
| Timed suffix 0x542c290..0x542c4f9 | 608/617 | +27 scalar, +54 and +168 group |
| Signature 0x542efe0..0x542f1c2 | 476/482 | +25 and +93 group |

The 141-byte address at 0x581fec0 and 479-byte group at 0x5821540
are unique hits. The lower group at 0x2cd7d90 spans 540 bytes.
The 229-byte scalar fits both 0x2cd7ac0 and 0x5821250. All four calls
in the unique group (+95, +162, +229, +292) select 0x5821250. The
signature fits both 0x2e3c0f0 and 0x542efe0. The unique QC callback
0x5820e50 selects the latter at +173. The timeout callback 0x5820c70
calls 0x542c290 at +173. These are positive xrefs, not a caller census.

## Implementation and comparison

[rows.rs](rows.rs) retains function pointers for the three readers,
two callbacks and address helper. The proof row wraps the address
once more before pairing it with the vote. These source types and
retention choices are hypotheses. The temporary fork uses the previous
metered word reader with the MIT bincode 2.0.1 collector from
src/de/impl_core.rs. The script verifies the cached crate digest.

The eight object E8 operands are zero with R_X86_64_PLT32 and addend
-4. For each, the script computes S - 4 - P from the matched symbol
address S and field VA P. The inputs to this calculation exclude all
eight target fields. [placed.bin](placed.bin) contains those patched
object sections in table order. 1,777/1,801 raw bytes and 1,769/1,769
fixed bytes match before placement, 1,801/1,801 after. Only these
three prior windows are replaced. No twin or helper credit is added.

[records.json](records.json) includes raw objects, FDE addresses,
target hashes, candidates, signed field destinations, jump tables and
frame records. Across ten distinct FDEs, two raw and eight qualified
before placement, all 3,812 fixed bytes and 426 CFA bytes match. All
ten CIEs use zR, without LSDA. The scalar and slow reader at 0x58225c0
use tables at 0x935bdc and 0x935c24. RELATIVE slots 0x64e6c38 and
0x64e7f78 resolve to the slow reader and 0x5822700 respectively.
The invalid-discriminant specializations share one 14-byte body.

## Reproduce

From the repository root with Python 3.12, Capstone 5, rustc +1.95.0
(59807616e), edition 2021, opt-level 3, overflow checks, v0 symbols,
ThinLTO, 16 node CGUs and saved objects. No captured or linked program
is executed. Use --write to refresh the two results and --register to
apply the three replacements via the existing shard helper.

~~~sh
p=research/work-items/RE-005-node115-serialization-vote-bindings
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/trace.py" >work/vote-bindings.log
cmp "$p/offline.log" work/vote-bindings.log
python3 -B -m unittest tests.test_serialization_vote_triples_115 tests.test_serialization_address20_reader_115
~~~

[Offline output](offline.log) checks two clean builds, one bit flipped
at each byte, truncations, changed frame programs and ranges, lower
group and scalar substitutions and address +1. Without retaining the
address, signature and timed pointers, the object-only control gives
137, 479 and 614 bytes respectively. A short address input of 19
bytes takes the missing-one path. On a failed first group the second
group is skipped. See the [address](../RE-005-node115-serialization-address20-reader/)
and [tuple](../RE-005-node115-serialization-vote-triples/) branch records
for the same fixed bytes. No cryptographic operation is modeled.

## Limits

This predicts selected calls using the target layout and five external
operands. A standalone final link is open. The two panic slots are
checked to their starts only. The compiled Location paths and lines
(fork/de.rs 246 and 225) differ from impls.rs 499 and decoder.rs 93.
No vtable is needed on these paths. Original type identities, other
data, full helper closure and whole-component identity remain open.
Next distinguish the two 232-byte cleanup copies for 0x2cf04a0.
