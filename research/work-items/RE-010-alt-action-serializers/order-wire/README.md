# RE-010 · #3912 · Which buffered field does Order call?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF inspection. Original virtual addresses and exclusive FDE ends.
Source base `8a8b4048bd8fe893a119782340ff56c285c27d52`. The scoped files at
merge `cf45b370d0f7d1d477fdcc64889a5f704d55657d` (#11502) were unchanged.

## Target path and correction

[The earlier four-copy probe](../../RE-005-i3912-order-asset-wire/README.md)
used a disposable change from bare u32. The landed implementation instead
used `types::Asset`. Both it and `vote_global::AssetWire` emit an integer
in JSON. Their buffered newtype names distinguish them.

[check.py](check.py) follows the `orders` field, 56-byte element step,
`OrderWireSerde` name and one-byte `a` key through three direct calls per
row. Each address is a whole FDE inside .text. The final helpers load a
dword from r8 (long) or rcx (short), store tag 3, then store tag 0x13,
a RIP-relative name and **length 9**. The name is `AssetWire`. The last
pair extends the older probe to a third literal pool.

| Action | Sequence | Order | Field writer | Name | Final length immediate |
| --- | --- | --- | --- | --- | --- |
| 0x2d43420 | 0x2512890 | 0x28926d0 | 0x25119a0 | 0x5edf4d | +115 |
| 0x2d43980 | 0x2510960 | 0x2893090 | 0x2514470 | 0x5edf4d | +106 |
| 0x36adc90 | 0x45a6560 | 0x3be3a60 | 0x45a5a50 | 0x7db4ea | +126 |
| 0x36ad4e0 | 0x45a68d0 | 0x3be3f10 | 0x45a76f0 | 0x7db4ea | +118 |
| 0x5933b00 | 0x4ff0fb0 | 0x51789b0 | 0x4fef040 | 0x91bfe2 | +126 |
| 0x5934200 | 0x4ff0340 | 0x5179660 | 0x4ff0e80 | 0x91bfe2 | +118 |

The 24-unit main harness has two matching Order definitions. The test
resolves their full PLT32 symbols at decimal +293 and +263 within this
binary's ET_REL inputs. Both hypotheses give the same parent bytes,
keys and relocation shapes across all six FDEs (5,730/6,573 raw,
5,685/5,685 fixed). In the first pair of children the PC32 fields are
at +101 and +92. Masks use only the four-byte object fields
with addend -4. No immediate is masked.

| Source | 0x25119a0 raw | Fixed | 0x2514470 raw | Fixed |
| --- | ---: | ---: | ---: | ---: |
| Landed `Asset`, length 5 | 377/412 | 375/376 | 349/384 | 347/348 |
| Corrected `AssetWire`, length 9 | 378/412 | 376/376 | 350/384 | 348/348 |

The only fixed differences before correction were +115 and +106.
The four-unit `separate-unit` build of `shared` directly links the same
two parents to the remaining helper shapes. The two 321-byte FDEs
each agree at 287 raw and 285/285 fixed bytes. Both 294-byte FDEs
give 260 raw and 258/258 fixed bytes. Those four whole helpers are
absent from the landed comparison. The checker pins their new body
hashes and every relocation offset, type, width and addend. Across
the six children that gives 1,822/2,026 raw and 1,810/1,810 fixed.
No new window is claimed.

`VoteGlobalAction::I` already supplied the two correct bodies under
`SerializeStructVariant` symbols. The variant calls at +4239 and +3887
(operand offsets) reach 0x25c6510 and 0x25c55a0 respectively. A body
search could therefore find the right bytes at all four addresses
without following the Order `SerializeStruct` call. The corrected model
reuses the existing wire newtype only in `OrderWireSerde.a`. The real
Rust module of that type remains unknown.

## Independent cancellation counterexample

The same merge changed the archived symbol at 0x46c9950 from
`CancelByCloidAction` to `CancelAction`. The body, masks and shortened
references stayed identical. **Reject the latter attribution** in the
archived comparison and registry. Dispatch slot 4 calls 0x46c9950,
whose +176 operand leads to 0x419faa0 and the 20-byte cloid items.
Slot 3 reaches 0x3c25890 and 0x41a4110 with 16-byte order-ID items.

The [cancellation replay](../../RE-005-i3912-cancel-by-cloid-writer/README.md)
on the current four-unit `separate-unit` build again finds both 533-byte
parents equal at all 497 fixed bytes. At 0x419faa0 the cloid child
matches 879/879 fixed bytes. The other matches only 685/879. Crossing
the collections reverses the result. The current four-unit
`inline-maps` build lacks the 533-byte cloid candidate, so its lone
matching parent gives the wrong attribution. The historical report and
registry are preserved. Neither is evidence for the rejected name.

## Replay

[Offline output](offline.log) contains the compiler, source hashes,
field relocations, raw differences, target paths, 36 mutations (three
calls, key, name suffix and length per chain), cancellation controls and
focused tests. Other callees, error paths, linked equivalence, coverage and ownership
remain open. Captured binaries and release harnesses were never run.

Use a clean checkout with the landed commit available, vendor sources,
Cargo 1.95.0 and empty build directories. The control replaces just
`types.rs` in a disposable copy. Run from the repository root.

```sh
set -eu
P=research/work-items/RE-010-alt-action-serializers
Q=research/work-items/RE-005-i3912-cancel-by-cloid-writer
C=src/node115-alt-trading-action-serialize
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
d=$(mktemp -d)
mkdir "$d/old"
cp -a --parents "$C" "$P" "$d/old"
git show cf45b370d0f7d1d477fdcc64889a5f704d55657d:"$C/src/types.rs" > "$d/old/$C/src/types.rs"
for dep in src/* research/work-items/RE-012-node115-tuple-line-writers; do
    if [ -d "$dep" ] && [ ! -e "$d/old/$dep" ]; then ln -s "$PWD/$dep" "$d/old/$dep"; fi
done
PYTHONPATH="$P" python3 -B - "$d" <<'PY'
from pathlib import Path
import sys
import rebuild as r
d = Path(sys.argv[1])
for root, out, feature, units in [(d/'old', 'control', '', 24), (r.ROOT, 'wire', '', 24),
                                  (r.ROOT, 'separate', 'separate-unit', 4)]:
    r.FIXED.symlink_to(root)
    try:
        r.build(d / out, feature, units)
    finally:
        r.FIXED.unlink()
PY
python3 -B "$P/order-wire/check.py" --control "$d/control" --objects "$d/wire" --separate "$d/separate"
python3 -B "$Q/check.py" "$d/separate"
python3 -B tests/test_alt_action_serializers_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path "$C/Cargo.toml"
```

## Complete 13-layout check

The source correction blocks the previous `--build` comparison. The
archived [report](../comparison.json) and [bodies](../bodies.bin)
remain the exact 4,127-row result from #11502. Building the corrected
code in all 13 recorded configurations produced 4,169 rows. Relative
to the archive there are 59 additional candidates, 17 missing
candidates and 45 changed rows. The independent source body
archive grows by 19,473 bytes. These differences confer no coverage
or registration. The 45 retained changes are 40 reference lists and five symbol selections. None changes a retained body. The current 2,210,274 compared bytes (2,001,894 raw-equal) are 4,166 fewer than the historical count. The absent rows include CDepositAction2 at 0x46ab040 and TwapCancelAction at 0x46ac260. They remain historical evidence.

[delta.json.gz](delta.json.gz) records every difference by original VA.
A null entry removes one row from the **new comparison only**. An
object supplies a complete new row or just the replacement fields of a
retained row. The hex suffix stores only newly compiled Rust bytes. Read with gzip -dc.
The projection verifies the two original SHA-256 values, the delta
digest and both resulting SHA-256 values. `--build` requires exact
equality of the freshly emitted ordered JSON and all body bytes with
that projection. The default replay still checks the historical files.
The focused tests measure both and reject mutations of each input,
a stale build, a changed report and truncated code.

[Recorded output](layouts.log) contains the 13 compiler settings and
input hashes, comparison digests, all per-address changes and negative
controls. The builds used the same fixed symlink, Cargo flags, harness
and toolchain as above with fresh target directories. They ran
sequentially. The saved ET_REL files were read using the unchanged
post-Cargo object reader in `BUILDS` order. The same `search`, `records`
and `measure` routines produced the report. To repeat the full check
use `python3 -B "$P/rebuild.py" --build "$d/all"` in the environment
above. The 13 builds need roughly 21 GiB of disposable space.

### Reading the differences

The deterministic symbol selected by a local body match can change
with codegen. In addition to the 533-byte example, three 480-byte
payloads share a parent body. The focused test checks their tag bytes
and lengths, both direct call edges, and both stride instructions
at collection offsets +316 and +643. The [tag arms](../../RE-010-action-serialize-tag-dispatch-115/arms.tsv)
and [earlier replay](../../RE-005-i3912-tagged-order-arms/README.md)
give independent labels.

| Caller site | Payload | Collection | Wire tag | Stride |
| --- | --- | --- | --- | ---: |
| 0x2bcf541 | 0x25e2390 | 0x2276da0 | cancelByCloid | 20 |
| 0x2bcfa2e | 0x25e58e0 | 0x2273f30 | cancel | 16 |
| 0x36b25d1 | 0x46c9b70 | 0x419bf60 | cancelByCloid | 20 |

The full corrected search selects CancelByCloidAction at 0x46c9950,
in agreement with the node. Both reports select CancelByCloidAction
for all three 480-byte bodies. Reject this name at 0x25e58e0. The
six-byte tag and two 16-byte steps agree on CancelAction there.
The archived report and registry are unchanged.


The 321- and 294-byte helpers at 0x50ada00 and 0x50ae5f0 likewise
match the new short Order field bodies. The actual callers are
`VoteGlobalAction` at 0x53b881e, 0x53bb98e, 0x53b0ede and 0x53c076e.
The records alone cannot identify their Rust generic arguments.
Other incidental symbol and call changes have no inferred semantic
or ownership effect in this packet.
