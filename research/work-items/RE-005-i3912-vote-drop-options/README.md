# RE-005 #3912 · VoteGlobalAction cleanup and optional fields

Component action-wire. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 4256faeeea. Can the nine-byte deficit in
[the earlier comparison](../RE-001-node115-foundation-global-vote-drop/)
be removed with the independently authored action model? What changes
in the vote destructor reached by the buffered variant readers and by
the enclosing Action destructor?

## Evidence

ELF VAs, exclusive ends. Each start has a complete .eh_frame FDE and
a distinct post-ThinLTO function of the same size. Direct branch sites
are listed below. The replay checks their enclosing FDEs and destinations.

| VA range | FDE | Table | Sites | Raw | Outside relocations |
|---|---|---|---|---:|---:|
| 0x36ddf40..0x36de254 | 0x11f451c | 0x79bf90 | 0x3739cd6, 0x3744e7d | 673/788 | 660/660 |
| 0x3b638e0..0x3b63c0b | 0x123c02c | 0x7ae248 | 0x3aa8c45, 0x3aa9055 | 693/811 | 683/683 |
| 0x3d59cc0..0x3d59fd9 | 0x125cc58 | 0x7bd06c | 0x3d58386, 0x3d6470f | 675/793 | 665/665 |

Only 0x36ddf40 and 0x3d59cc0 are new windows. Together these have
1,348/1,581 raw equal bytes and 1,325/1,325 equal outside fields.
The [other registration](../RE-001-global-vote-3b638e0/) in
7ed1ec638e already covers 0x3b638e0. Its independent reproduction
here tests the change to slots 64 through 68 and adds no credit.

The third site pair includes the [Action drop](../RE-005-i3912-inline-action-drop/)
at 0x3d58190. The table at each operand +33 has 110 signed offsets.
All three paths subtract 20, select 77 on underflow and skip dispatch
above 109. Slots are cleanup indices. No wire discriminants are inferred.

## Implementation and comparison

The private build uses the repository Rust action model, with the Asset
key in the L_ tree and an outlined validator profile. The plain probe
retains both optional decimal and optional validator vote destructors.
Removing the latter yields exactly the same object body. Removing the
optional decimal, with or without the optional vote, gives the same
779-byte miss. Thus retaining the optional decimal suffices here.
The cause in the original compiler invocation remains unknown.

In the matching object, slot 94 materializes the high bit and ORs in 20,
adding four bytes. At slot 80 the second capacity at +48 uses a copy,
negation and overflow / no-carry branches, adding five bytes. This skips
zero and the high-bit sentinel. The earlier signed test also skips larger
unsigned values. The log checks these branches at six boundary values.
No malformed object is created or executed.

Retaining the reference oracle change drop gives the 793-byte shape
with the longer branch sequence at slot 89. Separating the optional
string of the five SetPerpDex variants and retaining its drop gives
the 811-byte shape. Only this table separates slots 64 through 68
from 54 and 101. Unvalidated of PerpCoin is a destruction stand-in
for a distinct string wrapper. Neither it nor the tree substitution
establishes the type used by any decoder.

All 2,008 fixed bytes agree, with 2,041 raw equal of 2,392. Each
function has one PC32, 24 PLT32 and seven GOTPCREL fields, all
four bytes with addend -4. Only these displacements are masked.
CIE, CFI and 40 LSDA bytes agree for each. The table comparison
checks every signed entry separately. Reversed tables, short bodies,
and fixed-byte mutations are rejected. Changing the table displacement
survives the code mask, which is why the destination is checked too.

There are 61 matching local helper sites outside their own fields,
21 verified GOT references and three unwind resume edges.
The 730-byte tree helper at 0x3930d60 differs in 14 fixed bytes at
each use. Outcome drops at 0x36df470 and 0x3b642a0 have 1,077 and
789 bytes against 1,189. SetBole has 426 against 357 at 0x36dc470,
0x3b62270 and 0x3d59260. The checker also reopens the unplaced object bytes from four other
packets at all six distinct destinations with gaps. All eight call
sites therefore have a separately qualified callee. The three
SetBole sites reuse one object and the tree is a layout stand-in.
See the final six log rows for packet names, offsets, body digests
and counts. This is evidence across builds. No single build closes
all helpers. No vtable observed. No helper credit.

The plain destructor was selected to resolve the earlier negative,
and the 793-byte instance for its matched Action caller and outcome
helper. At 0x26b2250 and 0x3f3ee20 the same plain code and table
match, but the outcome operand +251 reaches different-sized bodies.
For the 793-byte body, 0x27811a0 differs at +139 and 0x34acdc0 at
+251. All four fail the repository reuse check. None is registered here.
The raw operands, failed edges, control hashes and function bytes are
in comparison.json, offline.log and bodies.bin. Transitive callees,
final placement, the full denominator and identity remain open.
Next resolve the SetBole size gap. No gate change.

## Reproduce

Linux x86-64, Python 3.12.3 with assertions, pyelftools 0.33,
Capstone 5.0.7, rustc and Cargo 1.95.0. Run from the repository
root in Bash. The builds share the locked offline dependency output.
The private probes use 16 codegen units, opt-level 3, overflow checks,
ThinLTO, import limit 200 and true as linker. No executables run.

```sh
p=research/work-items/RE-005-i3912-vote-drop-options
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 5 \
  --target-dir work/deps79 --target x86_64-unknown-linux-gnu --offline --locked --release \
  --manifest-path research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml --bin alt-action-harness
for i in b c; do
  for m in plain oracle dex neither no-vote no-decimal; do
    bash "$p/build.sh" work/g79$i-$m work/deps79 "$m"
  done
  python3 -B "$p/check.py" --build work/g79$i-{plain,dex,oracle,neither,no-vote,no-decimal} >work/replay79$i.log
  cmp work/replay79$i.log "$p/offline.log"
done
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Add --write to the first build comparison to regenerate the stored
records, then run check.py --register and make catalogue. Both clean
object sets reproduce all recorded bytes and the complete comparison.
