# RE-006 · #3915 · Which sibling supplies the trailing spot row's addresses?

Node #115 Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Orderbook. ELF VA `0x58eeb20..0x58ef281`, one 1,889-byte FDE. Base
`5a7bffa709f37f4650bee7810065302e18291875`. Static analysis only.

The [original four-unit build](../RE-006-node115-orderbook-trailing-row-58eeb20/README.md)
already matches 1,657/1,657 bytes outside 58 compiler relocations. The
registry compared 1,687 raw-equal bytes. This packet places all 58 fields
from other functions, for 1,889 raw-equal bytes without a mask. The same
window keeps both earlier candidates. No new extent, owner or gate.

## Method

[verify.py](verify.py) constructs the candidate before opening the capture.
The inputs from the original build are the Rust section and its relocation
offsets, kinds, widths and addends. The prior row's measured destinations
are **not** inputs. The roles were assigned retrospectively with the
existing analysis available. This is target-assisted placement, not an
independent reconstruction of the link layout.

* The [trigger writer](../RE-006-node115-orderbook-p03-trigger-row-58ecac0/)
  at `0x58ecac0` supplies 45 fields including the ordinary-order branch
  to its own entry. It shares the single power table at `0x91b7c0` and
  the drop specialization at `0x5956600`.
* The [info writer](../RE-012-info-spot-trailing-115/) at `0x23e02c0`
  supplies 12 more, including constants and rounding in the trailing
  price calculation. The role order changes because the conversion moves.
* The [spot condition writer](../RE-006-i3915-trailing-text/)
  at `0x5a20e80` supplies the text helper. The corresponding trigger
  and info calls lead to different functions.

[records.json](records.json) names the source, role, base, kind and addend
of every field. The signed PC-relative value is base + addend − field VA.
GOT references use the slot VA. The final byte of the PURR text has addend
+4 instead of −4. The verifier checks the peers' own references and full
body hashes after placement. Substituting the info writer's scale table,
vector drop, ordinary writer or description helper yields 12, 4, 4 and 4
wrong bytes respectively. Each substitution would pass the old masked
comparison. The original 1,657 fixed-byte mutations still fail.

This result concerns placement only. It grants no operand-content credit
to declarations, including C symbols. The original callee, layout and
compiler-option uncertainties remain. See the [unwind comparison](../RE-002-i11364-unwind-sweep-spot-trailing-row/)
for the FDE and exception table.

## Reproduction

Python 3.12.3, pyelftools 0.33, rustc 1.95.0, Linux x86-64. Two fresh
builds reproduced the previous body and census. Use the original build
commands from the repository root. Only object generation is required.

```sh
d=research/work-items/RE-006-node115-orderbook-trailing-row-58eeb20
p=research/work-items/RE-006-i3915-trailing-row-destinations
f=research/work-items/RE-002-i11364-unwind-sweep-spot-trailing-row
for n in a b; do
  sh "$d/build.sh" "work/row-$n"
  python3 -B "$d/verify.py" --objects "work/row-$n/row"
  python3 -B "$f/verify.py" --objects "work/row-$n/row"
done
python3 -B "$p/verify.py"
sha256sum -c "$p/MANIFEST.sha256" "$f/MANIFEST.sha256"
```

[Offline results](offline.log) retain the unplaced and placed counts
and the wrong-sibling offsets. Next check the actual child-vector drop
against a build using the complete row type.
