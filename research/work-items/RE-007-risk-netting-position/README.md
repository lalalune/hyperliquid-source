# RE-007 #3916 · Position dependency of the netting side check

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 36767cf80db5bc0ce21fd4811fd86efdbba4eaba. MIT. This is a
helper comparison for RE-007-risk-netting-side. It adds no window.
Assets already registers the reader as node115-fp-i3908-b9-assets-42051d0
in RE-004-i3908-b9-price-band-and-average. This check binds the risk
caller's slot, all four operand destinations and the dependent FDEs
without adding a second registration.

## Observed comparisons

The call at 0x469ba65 reads slot 0x64e7b48. Its RELATIVE addend
is the start of the first complete .eh_frame FDE below. The other
two FDEs are its direct call targets. All lengths agree with the
corresponding rustc STT_FUNC and object frame lengths.

| ELF VAs, end exclusive | Raw | Outside RELA | Placed |
| --- | ---: | ---: | ---: |
| 0x42051d0..0x420536a | 397/410 | 394/394 | 410/410 |
| 0x455cb20..0x455cc3c | 284/284 | 284/284 | 284/284 |
| 0x420adb0..0x420af49 | 397/409 | 397/397 | 409/409 |

The reader checks each PC-relative operand against an explicit
destination, relocation kind, width, addend and symbol constraint.
It applies only these object relocations, with no other masking.
offline.log preserves raw bytes, symbols, fields, CIE, CFA and
the four dynamic slots. Frame programs agree after terminal DW_CFA_nop
padding. No LSDA or personality is present. Flipping the low bit at
each byte separately fails exact placement in all 1,103 trials.
The ring search and leverage FDEs are controls already registered by
the collection and assets work respectively.

## Interpretation

The caller reads a 64-byte position keyed by asset. The flat case
searches 72-byte pairs, wraps the logical index and skips eight bytes.
The tree path examines length at +0x322 and children at +0x328.
A hit copies four 16-byte chunks. On a miss the call at 0x42052c8
passes the result buffer to the leverage routine. The subsequent
lookup requires asset / 10000 to equal the word at +80 and asset %
10000 to index a 32-byte row. Its word at +24 becomes position +56.
The size at +16 and 32 bytes at +24 are cleared.

look.rs imports the MIT model in RE-004-i3908-perp-and-spot-meta-wave2.
The separate empty and reset steps let the optimizer forward the
return buffer and defer zero stores until the row is available.
These are compiler choices. A single aggregate initializer with a
private leverage routine gave 420 bytes and a stack temporary in the
exploratory build. The test checks object offsets and exercises a
wrapped ring, a multilevel tree, valid and missing keys, both isolated
modes, boundaries of the asset partition and invalid indices.
The independent checks use locally created values only.

The exported table lookup is the prior model's stub. In this build
it supplies no tiers, hence the test leverage of three. Target slot
0x64e6dc0 instead names 0x3c43150, outside this comparison. The slot
0x64df830 resolves to 0x1680c10. Both panic sites reference the same
target Location at 0x64768a8, l1/src/perp_meta.rs line 163 column 38.
The object Locations differ and are printed separately. Placed equality
assumes these bindings. It does not close the table implementation,
panic data, error behavior, source type identities or component identity.

## Replay

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12
and pyelftools. No external crates. The static readers are shared with
RE-007-risk-margin-bin. The target is never executed.

```sh
p=research/work-items/RE-007-risk-netting-position
bash "$p/run.sh" > work/lookup.log
sed -E 's/finished in [0-9.]+s/finished/' work/lookup.log | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
