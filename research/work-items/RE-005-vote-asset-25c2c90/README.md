# RE-005 #3912 · VoteGlobalAction B optional asset, pointer ABI

Component action-wire, dependency vendored-crates. Linux x86-64 node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2eb80429e5. Do the lower MessagePack and pretty JSON copies use
the AssetWire name found by the [earlier pretty JSON](../RE-005-i3912-vote-global-asset/)
and [MessagePack](../RE-005-i3912-vote-rmp-asset/) studies? Does their
second argument pass the option by address?

## Observations

ELF VAs. [census.py](census.py) checks the following two routes.
[census.json](census.json) retains the arm bytes, three adjacent table
destinations, linked and object references, control bodies and unwind
records. The family names follow the [dispatcher data](../RE-005-i3912-action-payload-data/operands.tsv)
and the two Rust serializers.

| Route | Named MessagePack | Pretty JSON |
| --- | --- | --- |
| Action call | 0x2bcfd4f | 0x2bcabc9 |
| VoteGlobalAction | 0x28ebdf0 | 0x28f3eb0 |
| Table base | 0x5fc954 | 0x5fceac |
| B block | 0x28ee144 | 0x28f5fd2 |
| Tuple constructor | 0x2611ac0 | 0x26115f0 |
| First element | 0x25c3770 | 0x25c2fc0 |
| Second element call | 0x28ee207 | 0x28f606d |
| Second element FDE | 0x111f734 | 0x111f9c4 |
| Half-open text extent | [0x25c2c90, 0x25c2e1c) | [0x25c3a90, 0x25c3c14) |
| LSDA | 0x226dd0 | 0x226f98 |

Both subtract 0x14 and select slot 0x4d on borrow. Input word 0x2e
selects slot 26, whose relative offset reaches the B literal load.
The first element receives payload +16. Both first-element writers
load Address at 0x5ed201, call 0x2508630, then load User at 0x45a0ec.
They already have RE-010 comparisons under foundation, with a different
serde tuple type. This probe establishes the caller and literals only.
On success the second gets
the option at +8 by address in rdx or rsi. MessagePack writes the
success word 0x8000000000000004 through the result pointer. Pretty
JSON clears eax.

Both check the dword at the option pointer against one. The absent
branch writes tag 14 without allocation. The present branch wraps the
dword at +4 with tag 3, boxes that content, writes tag 19 with the
nine bytes at 0x5edf4d (AssetWire), boxes again and uses tag 15.
Both request 64 bytes per box, grow at length equal to capacity through
0x64e5f90 and append with stride 64. There are three direct cleanup
calls to 0x25f9e80 per body. No vtable load identified.

## Implementation and comparison

The [probe](driver.rs) derives Serialize for a bounded tuple model.
User and the other variants supply context only. The
[build](build.sh) uses the locked RE-010 deserializer harness dependency
graph. In a disposable copy of vendored serde 1.0.229, it marks the
tuple field method inline(never) and adds a Vec push root, following
the earlier asset study. In the initial unmodified build the pretty
writer measured 387 bytes. Its direct grow_one call at +210 differs
from the node's six-byte GOT call. The additional root exposes growth
across crates. These are code generation choices, with no claim about
the original source attributes.

The control substitutes the serde newtype name Unvalidated, the model
in src/node115-alt-trading-action-serialize/src/vote_global.rs for B.
The linked literal changes and each equal-sized control differs in one
fixed length byte, 11 versus 9 at +110 or +108. This supports the
buffered representation. Final output bytes for the two wrappers and
parser behavior are separate questions.

Two distinct [object bodies](bodies.bin) reproduced in two clean builds.
Zero raw-equal and two qualified functions. 686/784 raw bytes and
680/680 fixed bytes agree. The 13 fields per body are eight GOTPCREL,
four PLT32 and one PC32 with width four and addend -4. The linked
code also agrees outside those operands. The checker verifies every
target address, resolves the indirect slots and resume import, then
applies the bindings to a scratch copy. Each per-byte flip breaks the
fixed comparison or changes a destination. Short and long inputs fail.
CFI agrees excluding CIE distance, initial PC, LSDA and personality
displacements. Both complete 49-byte LSDAs agree.

Content drop (1,005 bytes), allocation error and panic in cleanup match
outside relocations. Growth is 88 versus 100 bytes, malloc 178 versus
194. Personality sizes agree at 1,439 without an identity claim.
Helper placement, transitive calls, complete caller equality and the
component denominator remain open. Two dependency windows only. No
first-party bytes or gate changes. Next resolve the tuple constructor
at 0x2611ac0 and test the first-element type against the caller.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Cargo and rustc 1.95.0
(59807616e). ThinLTO, 16 driver codegen units, opt-level 3, overflow
checks on. Only static ELF inspection after compilation. Run from the
repository root with fresh build directories.

```sh
p=research/work-items/RE-005-vote-asset-25c2c90
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/basset85e
bash "$p/build.sh" work/basset85f
python3 -B "$p/census.py" --builds work/basset85e work/basset85f | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
python3 -B "$p/register.py"
make catalogue
python3 -B -m unittest tests.test_register_census_delta
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```
