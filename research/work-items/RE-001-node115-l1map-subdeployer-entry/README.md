# RE-001 #3906 · Sub-deployer action lookup and entry construction

Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 4256faeeeac8c06b8a7f2495579fb0d22bb2666e.
Can the reconstructed L1Map entry method account for both the action
order and the returned occupied and vacant views?

## Evidence

ELF VAs. One complete FDE [0x3cc80a0, 0x3cc83be). The checker decodes
the callers [0x4469de0, 0x446a859) and [0x469e2e0, 0x469eb74) and verifies
direct calls at 0x446a471, 0x469e674 and 0x469e76e. The first passes byte
9 before calling 0x3f195e0. See the [creation and update paths](../RE-010-node115-sub-deployer-table-insert/).

At 0x3cc80ce the length threshold for converting a tree to a ring is
32. The ring search call at 0x3cc81bd takes the address of a single
byte. The miss path compares the length with 63 at 0x3cc81cb before
calling 0x3892680 to promote. The tree search call at 0x3cc8307 also
takes a byte address. The small vacant arm stores the key at +16 and
23 at +32. The large vacant arm stores the key at +32. Both occupied
paths write 24 there. These last two tags use byte values left free
by the action type.

## Implementation and comparison

[entry.rs](entry.rs) instantiates the unchanged src/node115-base/src/l1_map.rs
with the [nested action enums](../RE-001-i3920-hip3-check-and-subdeployers/subdeployers.rs)
and a BTreeSet of 20-byte addresses. The 15 unit actions sort ahead of
the eight nested actions, even though their bytes start at 8. The tests
insert all 23 in reverse order, check the raw key representation, the
32-byte row stride, sorted traversal and a hit after demoting a full
23-key tree. An empty tree gives a compact vacancy. The 32 and 64
boundaries cannot be reached by distinct valid actions. The comparison
includes those branches. Names and original source structure remain
inferences.

Two clean builds give the same STT_FUNC and operands. Retaining another
consumer of the address set's owning iterator yields 798 bytes. Omitting
it gives 645. The only matching FDE has 757/798 raw bytes equal, 754/754
outside nine PLT32 and two GOTPCREL fields, all with addend -4. The
checker applies each observed destination and requires complete equality.
It rejects truncation, extension, a one-byte shift, a bit flip at every
offset and wrong symbols, relocation kinds and addends. Placement of
the personality, CIE reference, PC and LSDA pointer reproduces the
32-byte CIE and 84-byte FDE. The 40-byte LSDA including six call-site
records matches directly. No vtable operand occurs in this entry.

The searches at 0x4552d70 and 0x35bf6c0 match raw (793 and 368 bytes).
The 557-byte collector at 0x3dd7cd0 matches after checking and placing
13 fields, including four calls to the same iterator destructor used by
the entry. The checker resolves the allocator and personality slots and
the resume PLT import. [census.json](census.json) retains target bytes,
object hashes and operands, the control, helper bytes and unwind data.

## Reproduce

From the repository root on Linux x86-64, Python 3 with pyelftools and
Capstone 5, rustc +1.95.0. The checker stages the enums and the existing
[allocator declarations](../RE-001-node115-oracle-row-cleanup/cleanup.rs)
under work/. The command in each temporary build directory is
`rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes --crate-name=entry entry.rs --crate-type=cdylib -Clto=thin -Ccodegen-units=16 -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all -o libentry.so`.
The control adds `--cfg control`. Only the independent Rust tests run.
The comparison reads post-ThinLTO objects. The initial archive used
`census.py --save` and `register.py --write` via the census registrar.

```sh
p=research/work-items/RE-001-node115-l1map-subdeployer-entry
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
objdump -d -Mintel --start-address=0x3cc80a0 --stop-address=0x3cc83be artifacts/node/115/hl-node
```

## Remaining gaps

Only the entry is registered here. At 0x393fa50 the 905-byte iterator
destructor differs in 19 non-field bytes. The promotion and deque drop
give 448/449 and 1917/632 object/target lengths. See the separate
[promotion build](../RE-001-subdeployer-3892680/). Next isolate the
destructor's first divergent branch. No transitive helper, global data,
final link or whole-component identity claim. No gate change.
