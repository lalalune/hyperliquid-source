# RE-010 #3924 · HIP-3 liquidator transfer processors

Component `action-dispatch`. Static analysis of Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8e5ebcde35ca325e18f4eee06d1345eb906752bb.
Can one Rust transfer function reproduce all three arm 82 processors,
including validation, captured arguments and cleanup?

## Observations

[Prior transfer analysis](../RE-010-node115-hip3-liquidator-transfer/README.md)
established the central and timed predicates and reported a 557-byte
rebuild. The [scope inventory](../RE-010-node115-action-dispatch-scope/scope.tsv)
also identifies a private recording processor. Each caller passes an owned
input at RSP+8 and checks the word at RSP+0x30 against 0x1a2 on return.
All addresses below are linked ELF VAs. FDE ends are exclusive.

| Copy | Handler and call | Processor FDE | DEX offset | Handoff | Raw bytes equal |
|---|---|---|---|---|---|
| Central | 0x285e370 at 0x285e3ff | 0x2c675a0..0x2c677c6 | 0x7c0 | 0x2c3adf0 | 526/550 |
| Recording | 0x5349c80 at 0x5349d0f | 0x55e7850..0x55e7a76 | 0x1330 | 0x558c4f0 | 531/550 |
| Timed | 0x5349b70 at 0x5349bff | 0x55e7a80..0x55e7ca6 | 0x7c0 | 0x558e680 | 532/550 |

The comparison at +0x24 accepts lengths below 101. Failure releases
the owned name if its capacity is nonzero and returns 0x158. The
amount check at +0x4f rejects values at or above 0x0ccc_cccc_cccc_cccc
with 0x154 and the original amount at +8. Zero produces 0x30 or 0x31
according to the direction byte. A nonmultiple of 1,000,000,000
gives 0x19b before lookup. The resolver error propagates. Success
loads the index at row +0x50 and rejects zero with 0x156.

The recording LEA at +0xd0 differs from the other two in its displacement.
The handoff passes a 20-byte key copy, the index, mode discriminator 2
and a pointer to RSP+0x20. Stores starting at +0x126 place the index
and user references before the three name words, followed by references
to amount and direction. These captures have the same layout in all
three bodies. The LSDA protects [215,232) with landing pad +515 for
cleanup around lookup. The handoff at +0x18b has no local cleanup.

## Reconstruction and limits

[transfer.rs](transfer.rs) uses a deferred closure for the captured
arguments. An eager aggregate put the name stores first. The closure
and a separate key copy reproduce the observed order. A simple
greater-than-100 guard left offsets 39 and 40 different (100/JBE).
The less-than-101 guard with a layout hint and near-even LLVM branch
weights 51/49 emits 101/JB. An additional exported validation entry
matches the last four bytes of CFA padding by changing object layout.
These are experiment settings. Original source, weights, traffic,
exact types and the compiler configuration remain unknown. The
state, error and mode types project only the needed offsets, tags
and alignment. External Rust declarations stand for lookup and the
downstream operation. The test configuration substitutes doubles.

[bodies.bin](bodies.bin) contains two complete unplaced compiler FUNC
sections, central/timed at 0 and recording at 550. They differ only at
211 and 212. Across the three disjoint FDEs 1,589/1,650 bytes agree
raw and 1,578/1,578 outside RELA fields. Zero bodies agree raw, three
qualify, zero unmatched. No placement bytes are copied into the build.
[census.json](census.json) retains target bytes, caller witnesses,
callee hashes, relocation records, controls and frame inputs. CIE,
CFA, personality and LSDA agree under the repository unwind comparator.

Every field is four bytes with addend -4. GOTPCREL +0x3a, +0xa0
and +0x21a resolve through 0x64df4a0 to 0x635de30. GOTPCREL +0xe4
resolves through 0x64e6a68 to 0x446af70. PLT32 +0x18c goes to the
listed handoff and +0x222 to 0x63f0a50, whose slot 0x64ee178 imports
_Unwind_Resume. The verifier checks destinations separately. No
additional literal or vtable reference was identified inside these
extents. No credit for caller or helper bodies, downstream effects,
linked data, whole ELF or component identity. Next compare the three
handoffs and their uses of the captured fields.

## Reproduction

Run from the repository root on Linux x86-64. The script uses the
locked action dispatch logic harness offline for tikv_jemallocator,
rustc 1.95.0 with edition 2021, -O, checked overflow, 16 CGUs, thin
LTO, saved intermediates and object emission. Exact flags and versions
are in the census and [offline.log](offline.log). Two clean object
builds per layout must agree. Only the submit symbol hash suffix is
allowed to vary between checkouts. Use --write for initial capture.
No captured binary or release object is executed.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-hip3-transfer-processors
mkdir -p work/i31
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
for mode in normal recording; do
  opts=()
  if [[ "$mode" = recording ]]; then opts=(--cfg recording); fi
  rustc +1.95.0 --edition 2021 "${opts[@]}" --test "$p/transfer.rs" -o "work/i31/transfer-$mode"
  "work/i31/transfer-$mode"
done
python3 -B -m unittest tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Changing the acceptance threshold to 100 changes only byte 39 outside
relocations for every copy. Flipping one bit in turn in every processor
and caller witness byte plus mutating CFA and LSDA rejects 591 cases
per copy. Four synthetic Rust tests per layout check field offsets,
byte length, threshold and step boundaries, precedence, both zero
directions, resolution failures and the handoff.
