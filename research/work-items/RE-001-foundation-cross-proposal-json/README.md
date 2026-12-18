# RE-001 #3906 · Cross and Proposal object readers

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 1d7bf13cce. Static analysis only. Do the two JSON
dispatchers select the same row readers for objects as for arrays?

## Evidence

All addresses are ELF VAs. Each range is a complete half-open .text
FDE and matches one post-ThinLTO STT_FUNC in size. The [record](census.json)
gives the FDE, source symbol, original differences and decoded operands.

| Object visitor | Dispatcher / call | Raw equal | Equal outside fields | LSDA |
|---|---|---:|---:|---:|
| 0x27c17c0..0x27c1b3a | 0x1fc8bc0 / 0x1fc8d4d | 820/890 | 818/818 | 64 |
| 0x27aef20..0x27af25d | 0x2d6c060 / 0x2d6c295 | 764/829 | 761/761 | 60 |

**Cross.** The [liquidator_to_assets path](../RE-001-node115-liquidate-map-27cba90/)
also takes the array branch at 0x1fc8c75 to 0x27e5bc0. The two
890-byte visitors have just three different bytes outside the object
relocations. The object reads offsets 56 and 40 and shifts by six.
The array reads 24 and 8 and shifts by five. These give different
size hints for buffered key/value pairs and single elements. The
object calls 0x21e4c20 at 0x27c18a1, the array calls 0x21eb4f0
at 0x27e5ca1. Both reach builder 0x2dad6e0 and cleanup 0x2779a20.
The object probe selects Serde's owned MapDeserializer with JSON errors.
It models 48-byte Address and BTreeSet of Asset rows. The direct
StrRead and borrowed content instances are excluded.

**Proposal.** The [earlier array comparison](../RE-001-node115-proposal-map-27fdf10/)
uses 0x2812a90 via 0x2d6c151. Here 0x27aefe7 calls 0x285f820,
which reaches the fixed-width key decoder 0x26fa2a0. The value
call at 0x27af02c goes through 0x1dbc1d0 to 0x1f3b910. The array
uses 0x1dd3ea0 for the tuple. Both use builder 0x2da7120 and row
cleanup 0x2783b40. This fits a streaming L1TxHash and Proposal reader
with 160-byte rows. The names and enclosing types remain inferences.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3,
pyelftools 0.33 and binutils. Use a fresh output directory. Neither
capture nor probe is executed.

```sh
set -eu
d=research/work-items/RE-001-foundation-cross-proposal-json
bash "$d/build.sh" work/cross29
python3 -B "$d/census.py" work/cross29/liq work/cross29/pro >work/replay29.log
cmp work/replay29.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
for r in 27c17c0:27c1b3a 27aef20:27af25d; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

The [build](build.sh) stages the locked map-json dependencies offline,
reuses the two earlier Rust models and switches the Proposal JSON root
to from_str. The precompile-outer driver keeps SmallMap::visit_map
out of line, with optimization level 3, overflow checks and ThinLTO.
Two builds agree across eight map_rows objects per model. The six-unit
Cross and four-unit Proposal controls measure 874 and 828 bytes.
Use --write to regenerate census.json and bodies.bin. On the base,
run `python3 -B "$d/register.py"` and `make catalogue`.

## Results and limitations

Two relocation-qualified visitors, zero raw matches, zero unmatched
in this two-FDE selection. The [log](offline.log) covers 35 four-byte
PC32, PLT32 or GOTPCREL fields with addend -4. Checks include the
duplicate key literal, relative slots, memcpy GLOB_DAT, unwind PLT,
CFI instructions and 124 LSDA bytes. For each visitor only its own
same-length FDE fits the mask. Truncation, extension, a one-byte shift,
13,752 individual bit changes and four operand redirects fail the
full check. The redirects pass the mask alone.

The Cross iterator has 850 compiled bytes vs 834. Its builder differs
in 145 of 686 unmasked bytes. The Proposal builder has 874 vs 490.
The remaining sampled child bodies agree outside their fields.
No credit for helpers or array peers. Dynamic bindings, transitive
calls, the indirect iterator call, personality, vtables, final placement
and whole-component identity remain open. No gate change. Next test
whether the Proposal builder outlines its sort with a second map root.
