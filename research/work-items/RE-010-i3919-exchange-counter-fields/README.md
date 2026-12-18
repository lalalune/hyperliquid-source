# RE-010 #3919 | Which counter groups share the borrowed Locus writer?

Exchange, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0449a8a91e. Static FDE and object comparison. The 1,215-byte outer writer is first-party. Both new helpers belong
to vendored-crates, rmp-serde 1.3.0 Compound::serialize_field.
The exchange allocation follows the Locus counter path. No exclusive
parent ownership is inferred.

## Observations

Addresses are ELF VAs with exclusive ends. The ctr field at 0x2b70aa0
tail jumps at 0x2b70adc to 0x2c6de30. Its call at 0x2c6e136 leads to
0x2418800..0x2418cbf. See the [counter root](../RE-009-node115-rmp-locus-ctr-ac-root/README.md)
and [Locus stamp](../RE-010-i3919-exchange-locus-sinks/README.md) packets.
Selected edges from Capstone and complete target FDEs are checked by
replay.py. At +0x30, +0x38, +0x40 and +0x48 it reads four u64 values.
The leading keys p, m, l, L are at 0x5ed220, 0x5ed596, 0x5ed491
and 0x5ed597. Zero values contribute nothing to the length and skip
the write. The next three groups are omitted independently when
all five words of that group are zero. Each of the final two tests
combines n = 0 with the three default time words [0xf6401a, 0, 0].
The record thus has zero to nine children. A lone nonzero word at
+0xc0 selects c even if all four earlier c words remain zero.
These are the last five nested writes seen in that parent.

| Field | Key address | Value offset | Instruction | Destination |
| --- | --- | --- | --- | --- |
| M | 0x5ed598 | 80 | 0x2418b1c | 0x2418800 | 1,133/1,215 | 1,115/1,115 | 0x4d95850 |
| 0x2458c30 |
| b | 0x5ed2e5 | 120 | 0x2418b53 | 0x2418800 | 1,133/1,215 | 1,115/1,115 | 0x4d95850 |
| 0x2458c30 |
| c | 0x5ed599 | 160 | 0x2418b8d | 0x2418800 | 1,133/1,215 | 1,115/1,115 | 0x4d95850 |
| 0x2458c30 |
| s | 0x5ed338 | 0 | 0x2418be3 | 0x27568f0 |
| t | 0x5ed339 | 24 | 0x2418c1b | 0x24595d0 |

The 622-byte specialization at 0x2458c30..0x2458e9e tests five words
independently against zero. It writes the outer key in named mode,
selects map or array length from the five tests, then emits the passing
words with write_uint. The five one-byte inner keys in order are t, s,
c, u, l. Thus the all-zero inner record would have length zero and a
single nonzero word would yield length one, conditional on reaching
the helper. Default omission by the caller is a separate decision.
Mode and write errors are part of the compared branches.

For s the parent calls write_str at 0x2418bc9 then the Stamp writer.
For t the 91-byte specialization at 0x24595d0..0x245962b handles the
key and tail jumps from 0x245960b to the same writer, 0x27568f0. The
new object contains that exact symbol and reproduces the previously
registered 392-byte unlinked body, masks and target operands. Its
unwind comparison now returns equal for both copies, including the
four bytes of trailing padding that differed in the earlier build.
The [prior 91-byte comparison](../RE-001-i11362-w16n15-counter-field/README.md)
at 0x4e0dbf0 is a cross-check only.

## Implementation and controls

The derived control in counters.rs models the three groups with the same five default-skipped
u64 fields and the two time groups with Stamp. Names and types are
inferences, based also on RE-008-alt-pair-contexts/harness/l/src/exch.rs.
record.rs implements the outer writer with an explicit SerializeStruct
sequence, four Count newtypes from counter.rs and a non-inlined last
field. A second, uncredited pair forces that call to retain a dynamic
key. The writer takes a borrowed Vec sink. The driver requests monomorphizations
only. The locked dependencies, temporary inline controls in the vendored
serializer and chrono build are those of the Locus stamp packet.

| Start | Raw | Equal outside relocations | Other matching FDEs, controls only |
| --- | --- | --- | --- |
| 0x2418800 | 1,133/1,215 | 1,115/1,115 | 0x4d95850 |
| 0x2458c30 | 563/622 | 550/550 | 0x3d31a60, 0x4e0bb40 |
| 0x24595d0 | 85/91 | 83/83 | 0x4e0dbf0 |

Two independent builds agree. The scan covers every same-length FDE.
bodies.bin preserves the unlinked STT_FUNC bytes. census.json and
offline.log record the target hashes, bindings, raw counts and frames.
Only 31 PLT32 and 14 PC32 slots, four bytes each with addend -4, are
masked across the three representatives. The separate placement check
uses observed addresses, validates each key, shared helper symbols and
callee extents, then requires complete byte equality. Shifting each
operand by one, flipping one bit at each of 4,478 byte positions across
the seven bodies, truncation and extension are rejected. The census
verifier also rejects corruption outside the masks. CIE and FDE
programs agree, with no LSDA or vtable reference in these three bodies.

## Reproduce

From the repository root, Linux x86-64, rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7, pyelftools 0.33.
Only compile the probes. All intermediate files go under work.

```sh
s=research/work-items/RE-010-i3919-exchange-locus-sinks
p=research/work-items/RE-010-i3919-exchange-counter-fields
(cd "$s" && sha256sum -c MANIFEST.sha256)
d=$(mktemp -d work/ctr-fields.XXXXXX)
for i in a b; do
    bash "$s/build.sh" "$d/$i"
    bash "$p/build.sh" "$d/$i"
done
python3 -B "$p/replay.py" "$d/a" "$d/b" > "$d/replay.log"
cmp "$p/offline.log" "$d/replay.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2418800 --stop-address=0x2418cbf artifacts/node/115/hl-node
```

Creation used --write, then --register via the RE-008-alt-state-decoders
census registrar, followed by make catalogue.

## Open work

Three relocation-qualified representatives, 1,781/1,928 bytes raw,
no raw-equal whole functions. First-party credit is 1,215 bytes.
There is no credit for the duplicate parent, duplicate fields or the
previously registered Stamp. The transparent Count control also
matches. Substituting a u64 alias leaves eight mismatches outside
the operands at offsets 459, 460, 542, 543, 620, 621, 696 and 697.
The four checks for named mode use compare-zero and jump-equal
where the target compares to one and jumps on inequality. Neither
encoding is masked. This supports the code generation effect of a
newtype in these builds. It cannot determine the original type name
or whether the source used serde(transparent).

The two-CGU outer probe reproduces the 91-byte helper but differs
from the 622-byte group at ten positions and the 392-byte Stamp at
two. Its header writers are 439 vs 713 bytes, write_str 641 vs 1,184
and write_uint 809 vs 658. The eight-CGU derived probe matches both
field bodies and Stamp. Its outer writer is a negative control at
1,099 vs 1,215 bytes, with two calls to the Stamp field helper. Its
headers are 445 vs 713 bytes, write_str 507 vs 1,184, write_uint 837
vs 658 and collect_str 325 vs 337. The displaced calls and key pool
are target observations. Link layout, shared data identity and the
transitive helper graph remain open. Next test whether separating
the group and time types into distinct crates retains all four matches
in a single compilation. No gate requested.

## Follow-up | All six internal calls in one object

The separate probes above leave open whether a single compilation
can match the parent, both field helpers and Stamp. With Stamp in
a separate crate, use Count for n and the four scalar counters, and
a distinct u64 newtype Value for all five members of the repeated
group. The final field stays out of line via nested. The two newtypes
use identical derives. This is one sufficient source arrangement.
The original crate split and type names remain unknown.

Two independent builds each put all four functions in borrow's
post-ThinLTO unit 0. Each unlinked body is byte-for-byte equal to
the corresponding earlier compiled body. The relocation masks are
unchanged. Against the same #115 ELF, 2,141/2,320 bytes agree raw
and 2,108/2,108 agree outside the 53 four-byte operands. All four
unwind comparisons return equal. The six internal branches are
resolved by symbol, section and offset in that very object.

| Caller | Branch sites | Definition in the same object |
| --- | --- | --- |
| 0x2418800 | 0x2418b1c, 0x2418b53, 0x2418b8d | 0x2458c30 group field |
| 0x2418800 | 0x2418be3 | 0x27568f0 Stamp |
| 0x2418800 | 0x2418c1b | 0x24595d0 nested field |
| 0x24595d0 | 0x245960b tail jump | 0x27568f0 Stamp |

joined.py checks the actual object relocation referents, all key
bytes, the four hashes against census.json, target frame and branch
extents, shifted operands and single-byte corruption throughout the
four placed bodies. The earlier independent comparisons remain the
source of target addresses. No new windows or additional byte credit.
The five other direct helpers still differ in length, as shown in
joined.log. In particular the two header writers are 439 vs 713
bytes each. Next isolate their reserve and error paths without
losing the same-object matches.

From the repository root with the same toolchain and compile-only
restrictions as above, use a fresh directory.

```sh
s=research/work-items/RE-010-i3919-exchange-locus-sinks
p=research/work-items/RE-010-i3919-exchange-counter-fields
d=$(mktemp -d work/ctr-joined.XXXXXX)
for i in a b; do
    bash "$s/build.sh" "$d/$i"
    bash "$p/joined.sh" "$d/$i"
done
python3 -B "$p/joined.py" "$d/a" "$d/b" > "$d/observed"
cmp "$p/joined.log" "$d/observed"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
