# RE-001 #3906 · How does L1Map construct vacant oracle entries?

Foundation. Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 8d35da06afee892c41619d61de5231b465a09ef8.
Two complete relocation-qualified functions. Static target analysis only.

## Evidence

Addresses are ELF VAs. Each selected direct call is checked by decoding
from its caller FDE start. The raw calls, target bytes, object fields,
helper comparisons and unwind records are in [census.json](census.json).

* 0x366fb10, 0x433d961 and 0x38bacbc call [0x3cc83c0, 0x3cc87a2).
  The [duration lifecycle](../RE-001-node115-oracle-entry-lifecycle/)
  supplies the 48-byte row and selected special-key context. The value
  model is a double followed by six 32-bit words.
* 0x366f7e0 calls [0x3cd31a0, 0x3cd354c). The [previous miss](../RE-008-i3928-l1map-entry-3cd31a0/)
  used a different key model. The [tree lookup](../RE-007-risk-oracle-tree-search/)
  and [slice destructor](../RE-001-node115-oracle-row-cleanup/)
  constrain the 72-byte row. The nested map starts at +16. A 20-byte
  inner key, three inner words and three outer words model storage and
  drop behavior. Their nominal types remain unknown.

Both use the same 16-byte tagged key. The duration ring and tree calls
at 0x3cc850e and 0x3cc869f reach 0x45511c0 and 0x35bf930. The reference
calls at 0x3cd328c and 0x3cd340a reach 0x4558710 and 0x35bf030.
All four bodies match raw in their respective builds. The length
comparisons at 0x3cc83ea and 0x3cd31ca use 32. The miss branches
compare with 63 at 0x3cc851c and 0x3cd3296. Rust tests exercise the
31/32 tree boundary, a hit at 64, a miss there and both storage forms.

## Implementation and comparison

The checker makes an isolated copy of src/node115-base/src/l1_map.rs
under work/. It declares a vacant-entry local before demotion, assigns
it only in the compact miss arm and moves it into Entry::Vacant there.
No fields, stack offsets, alignment or padding are prescribed for that
local. This source variant reproduces the two frame sizes (0xd8 and
0x98) and the temporary accesses at rsp+0xc8/0xc1/0xd0 and
rsp+0x88/0x81/0x90 respectively. Repeating with the unchanged inline
constructor produces 978 and 925 bytes. This demonstrates sensitivity
to the local's scope. The original source spelling remains unknown.

| Start | Bytes | Raw equal | Four-byte fields | Equal outside fields | Placed |
|---|---:|---:|---:|---:|---:|
| 0x3cc83c0 | 994 | 960 | 9 | 958/958 | 994 |
| 0x3cd31a0 | 940 | 889 | 14 | 884/884 | 940 |

Each comparison spans one STT_FUNC and a whole FDE. Only one same-size
target FDE per row agrees outside all fields. Each zero placeholder
requires the recorded symbol role, offset, addend -4, PLT32 or GOTPCREL
kind and the specific target call destination or slot. The checker
verifies the allocator, cleanup and personality relative relocations
and the resume PLT import. It rejects shifted, short and long targets,
a bit flip at every byte and wrong symbols, addends and kinds. Both
32-byte CIEs and 84-byte FDEs match after placement. The 36-byte and
64-byte LSDAs agree directly, including five and nine call-site rows.
No vtable or switch table is needed for the two entries.

## Reproduce

Run from the repository root on Linux x86-64 with rustc +1.95.0,
Python, Capstone and pyelftools. The checker uses rustc directly,
without Cargo dependencies. For each layout it performs two clean
builds and one inline-constructor control. It compares saved object
sections from a cdylib build with 16 codegen units, ThinLTO, opt-level
3 and overflow checks. The nested layout retains the slice destructor
and a second iterator user with import-instr-limit=45. The allocator
declarations from the cleanup packet are unresolved link inputs for
static comparison. Only independently compiled tests with the system
allocator execute. Exact arguments and input hashes are in
[census.py](census.py) and [offline.log](offline.log).

```sh
p=research/work-items/RE-001-node115-l1map-oracle-entries
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
```

Initial archive and registration use census.py --save and register.py
--write. The latter uses the census registrar and routes both windows
to fp-foundation.json. The commands above are read-only for the packet.

## Results and limitations

The two entries add 1,934 bytes once, with 1,849 raw equal and
1,842/1,842 equal outside 23 fields. No helper gets new credit.
The slice cleanup at 0x4532720 also matches the prior unplaced body
and its five placed calls. 0x3dac1e0 agrees outside its fields only
in this helper check. Five direct helper builds still differ in length.

| Destination | Role | Object / target bytes |
|---|---|---:|
| 0x39109c0 | Duration tree iteration | 958 / 938 |
| 0x387e760 | Duration promotion | 417 / 418 |
| 0x3ddb3a0 | Reference demotion | 723 / 626 |
| 0x39371d0 | Reference tree drop | 1000 / 1065 |
| 0x38933f0 | Reference promotion | 483 / 484 |

## Cross-crate promotion control

The two one-byte deficits come from the stable sort call. In the
single crate driftsort_main uses PLT32 at +363 and +384 respectively.
Following the MIT [library probe](../RE-008-node115-lifecycle-btreemap-from-vecdeque/),
shared() moves the row types and L1Map into an rlib and adds one
upstream VecDeque to BTreeMap user. Two fresh builds per configuration
keep the entry text and field positions unchanged. In the downstream
object the entry still calls the local FromIterator instance, but that
instance now uses GOTPCREL to reach driftsort_main.

| Helper | Sort field | Relative slot → VA | Raw equal | Outside fields |
|---|---|---|---:|---:|
| 0x387e760 | +364 | 0x64e9240 → 0x36f0d60 | 384/418 | 382/382 |
| 0x38933f0 | +385 | 0x64e9010 → 0x36e49f0 | 429/484 | 424/424 |

Both promotion bodies match after placement. Their 68-byte FDEs and
32/64-byte exception tables also match. These are supporting checks
on the entry calls, excluded from this lane's new windows. The build
does not establish the original crate boundaries. Other packets cover
some helpers with different layout witnesses. The iterator, demotion,
tree destructor, transitive calls and whole-ELF identity remain open.
No acceptance gate is requested. Next isolate how the nested row
destructor changes the 0x3ddb3a0 demotion loop.
