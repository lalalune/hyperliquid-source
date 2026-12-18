# RE-006 #3915 • How does removal find and render child orders?

Orderbook, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, exclusive ends. Base f6dbb733ff on e8398345f8.
This extends the [ownership analysis](../RE-006-i3915-orderbook-ownership-result-collector/)
with compiled Rust for both the collector and callback. Only these two
complete .text FDEs are new. No gate change.

## Observations

The call at 0x58e1b0c in 0x58e1400 reaches 0x58eb380. At 0x58eb6b1
the builder reads pointer and count from order +0x58/+0x60 and prepares
a slice of qwords and three context pointers. Its call at 0x58eb6e8 enters
0x5b83370. The collector calls 0x5944560 at +0x56 and +0x108.
Both sites skip a first qword equal to 1 shifted left 63. The first
accepted element allocates four 168-byte rows. The second phase consumes
a local copy of the remaining iterator and grows only at capacity.
The output vector transfers into builder result +0x30 through +0x40.

The callback loads the context through RSI and a qword ID through RDX.
The first lookup is at book +0xe8, with a 20-byte key. Compact rows are
112 bytes with the value at +24. The next lookup uses the ID in the map
at value +32. Compact rows are 224 bytes with the value at +8. Tree paths
use 88- and 216-byte values. On a hit the call at 0x5944849 passes the
result pointer directly to 0x58eeb20. Either miss reaches 0x59447bc.

At 0x59447c8 the fallback calls 0x4ef4010 on the book and ID. A return
tag other than one skips the row. An invalid index into the 24-byte map
entries reaches the bounds panic at 0x594489f. An invalid slab index
from entry +16 instead skips the row, as does slot tag 2. There is no
second user comparison on that path. Slot stride is 272. The slab branch
calls 0x58eb380 at 0x5944867, closing the recursive call path. Crucially
the builder writes a further qword at result +0xa8 at 0x58eb876, whereas
0x5944877 copies just 0xa8 bytes into the callback result.

## Implementation and comparison

[state.rs](state.rs) models the two hybrid maps with the MIT node115-base
L1Map and uses the [FastMap lookup](../RE-004-i3908-b11-spendable-freeze-and-collect/harness/one/)
also used by [user-slot-extend](../RE-006-i3915-user-slot-extend/).
The allocator projection follows [combined-ids](../RE-006-i3915-combined-ids/).
The order, user, tag, context and result field names are inferences.
The slab builder is projected as returning a row and one opaque word.
The mapped builder is projected as returning only a row. Both builders
are unresolved archive contracts. Tests substitute markers for them.

| Role | FDE start | End | Raw equal | RELAs | After placement |
|---|---|---|---:|---:|---:|
| Child collection | 0x5b83370 | 0x5b83584 | 487/532 | 13 | 532 |
| Child lookup | 0x5944560 | 0x59448a5 | 805/837 | 9 | 837 |
| User search | 0x57f7bd0 | 0x57f7d97 | 440/455 | 5 | 455 |
| ID search | 0x57fbf50 | 0x57fc084 | 308/308 | 0 | 308 |
| Index lookup | 0x4ef4010 | 0x4ef414f | 287/319 | 8 | 319 |
| Row drop | 0x5b1e430 | 0x5b1e559 | 262/297 | 11 | 297 |
| Vector drop | 0x5b24900 | 0x5b249c2 | 174/194 | 6 | 194 |

Two new comparisons give 1,292/1,369 raw bytes, zero raw-equal
functions and two relocation-qualified functions. The final five rows
are cross-checks only, including the out-of-lane index callee. All seven
give 2,763/2,942 raw bytes, one raw-equal and six relocation-qualified.
All 2,942 bytes match after placing the 52 zero four-byte ELF RELA
fields by signed S+A-P with A=-4. No residual mask. PLT32 uses the
selected function or resume stub, GOTPCREL uses the dynamic slot,
and PC32 uses a Location matched by path, line and column. The role
assignments were informed by target disassembly. This tests consistency
with the selected layout, not independent linker recovery.

The verifier follows the compiled lookup's three function symbols to
the two deque specializations and the index probe. All three rebuild.
The 0x57fbf50 comparison identifies a specific 224-byte row consumer of
the prior layout-only specialization. The two drops reproduce the
recursive +0x30 vector and three byte vectors. The compiler emits the
drops out of line with different lengths at the lower inlining threshold.
Only the higher threshold is credited for them. No extra registration
for these helpers, other components or shared code.

For each row the verifier places the CIE distance, initial PC, personality
pointer and LSDA pointer where applicable, then compares CFI and exception
tables. The index probe alone has four additional trailing DW_CFA_nop
zeros and a correspondingly different FDE length. Both new FDEs match
exactly (84 and 80 bytes), as does the collector's 56-byte LSDA. The
callback has no LSDA. [windows.json](windows.json) retains raw differences,
roles, destinations, hashes, both frame forms and exception bytes.
Offsets in bodies.bin and unplaced.bin are identical. Only symbol hash
suffixes are normalized for display across checkout paths.

### Builder cleanup twin

The 1,889-byte mapped builder 0x58eeb20 takes a branch on tag 2 to
a call at 0x58eeb50 into 0x58ecac0. Its other route writes the same
vector offsets +0x30 and +0x40 at 0x58ef129 and 0x58ef132. Both
0x58ef228 and the slab builder's 0x58eb97f call 0x5956600. This
is a different vector drop from the collector cleanup. Replacing the
link address of the single compiled 0x5b24900 candidate with 0x5956600
while retaining all six destinations reproduces that second 194-byte
body, 104-byte FDE and 28-byte LSDA. The unrepositioned body fails.
Both drops call the recursive row drop at 0x5b1e430. The extra emission
is recorded separately as vector_twin and excluded from every total.

## Negative results and limits

Returning only a row from the slab projection produced a 796-byte
callback without the trailing copy. Moving a single row via an array
iterator got 837 bytes but allocated 0xe8 stack bytes instead of 0xf8
(differences at +13 and +803 outside RELA). The extra builder store
explains why the pair projection fits. Hashbrown 0.15.4 reproduced the
index instructions but its panic lines 90, 91 and 1919 disagreed. The
vendored 0.15.2 reproduces lines 88, 89 and 1886 and the embedded path.
The two indexmap paths also agree after remapping. No full dependency
revision or original build flags inferred.

Tests cover both map representations in all four combinations, layout,
empty and all-skipped input, duplicates, first-hit precedence, misses,
tag 2, zero, maximal IDs, invalid slot indices, growth and fallback for
a different user. The 3,087 static controls include every object byte,
shifted destinations, wrong relocation types, truncation, extra records,
unwind shifts and LSDA mutations. No claim about real renderer effects,
all input invariants, cycle prevention, complete helper/data/vtable
closure, runtime behavior or whole-ELF identity. Next trace the fields
written by the mapped renderer 0x58eeb20 and the consumer of the discarded
word from 0x58eb380.

## Reproduce

From repository root on Linux x86-64. Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, rustc 1.95.0. [verify.py](verify.py) performs two fresh
offline builds per setting using the locked Cargo profile, ThinLTO, PIE,
overflow checks, save-temps and four jobs. LLVM inline threshold 80
selects the collector and 225 selects the other six. At 80 the callback
is 289 bytes and at 225 the collector is 725 bytes. These are separate
comparisons, not a single matching build. The verifier remaps only the
two vendored source roots to the observed file prefixes. Static only.
Only independent Rust tests execute. Registration uses --write followed
by make catalogue.

```sh
d=research/work-items/RE-006-i3915-children
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test -j4 --offline --locked --manifest-path "$d/Cargo.toml" --target-dir work/i10/tests
python3 "$d/verify.py" >work/children.log
diff -u "$d/offline.log" work/children.log
objdump -Mintel -d --start-address=0x5944560 --stop-address=0x59448a5 artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x58eb380 --stop-address=0x58eb9c4 artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x5b83370 --stop-address=0x5b83584 artifacts/node/115/hl-node
```
