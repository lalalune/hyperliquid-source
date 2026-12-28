# RE-001 #3906 and RE-002 #11364 · Vote-map callers and ordering

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 442ad716c2c. Static analysis and offline Rust compilation.
No captured process or Rust probe ran. No UI changes.

## Where the two constructors diverge

The [plan](plan.tsv) records the observed addresses and 21 incoming
transfers, including one tail jump. In each of five pairs of map readers
the call to the constructor occurs at the same instruction offset.

| Reader bytes | First reader | Second reader | Call offset |
| ---: | --- | --- | --- |
| 653 | 0x28065e0 | 0x37aabf0 | +0x18f |
| 912 | 0x27e00d0 | 0x37907c0 | +0x1ed |
| 930 | 0x2820440 | 0x37a8e60 | +0x1f1 |
| 973 | 0x27cc670 | 0x3739a70 | +0x20e |
| 1,212 | 0x27a9840 | 0x3744b40 | +0x2a8 |

The first readers call 0x2d9b800 and the second call 0x3cc0bb0. Each
pair agrees in unwind fields and outside external displacements.
The [raw comparison](placements.json) lists all 417 changed reader bytes
and all 119 reference pairs, 59 of which change destination.

The [Rust model](../RE-001-node115-vote-map-from-unique/) sorts rows by
key, rejects adjacent duplicates and constructs the ring or tree. One
9,346-byte compiler symbol reproduces both constructors after placement.
Their two bodies differ in 255 bytes. Of the 71 references, 35 change
destination. Three point to switch tables and the remaining 32 reach
25 distinct pairs of functions. Of these, 24 pairs have equal sizes,
unwind fields and instructions outside their external displacements.
Those 24 pairs still have 35 differing destinations one level deeper.

**Field +0xf04 is the exception.** The direct calls at 0x2d9c703 and
0x3cc1ab3 reach different implementations of the equality operation
modeled by [RE-005](../RE-005-node115-outcome-eq-units/). Both jump
tables have 13 entries. Case 12 compares lengths at +24, then uses the
pointers at +16. At 0x2e46010 the arm starts at +0x9f and contains the
loop. At 0x3d2a730 it starts at +0xa2 and tail-jumps at 0x3d2a7ef to
0x46f31b0. In both loops two scalar bytes precede 16-byte and 4-byte
comparisons. Both advance by 22 bytes. Each loop has three mismatch
branches to a common false result. The outlined symbol is the slice
comparison for the model's SetSubDeployerInput. The evidence establishes
this particular difference. The two equality routines have other calls
and layout differences.

## Validator vote entry and its comparison closure

The [entry model](../RE-001-node115-l1map-vote-order/) also reproduces
0x3cc87b0, called at 0x3691900. It reaches the 433-byte deque search at
0x4555d80 and the iterator destructor at 0x393e830. The five comparisons
in the search all bind to the same compiled closure, 0x452b0a0 in the
node. Its two tables select seven outer and thirteen inner cases. This
comparison orders the validator key. The cases in the constructor path
above test equality.

## Scope and controls

The [ledger](results.tsv) compares nine whole symbols. Four new verdicts
belong to the provisional Foundation list, covering 22,121 already matched
code bytes. Of the five dependencies, the search, destructor and 93-byte
slice comparison already had equal records. The 1,241-byte equality
operation had a padding difference and the 1,093-byte implementation
lacked a verdict. No new code or data window or full-scope gate is claimed.

The [build](build.sh) uses rustc 1.95.0 and the existing licensed Rust
models. The three controls in [records.json](records.json) have identical
code and four additional trailing zero bytes in their call frame programs.
The eight-unit equality build and twelve-unit entry build eliminate this
difference. The eight-unit single-user build omits the additional tree
operation and reproduces the iterator destructor. The sixteen-unit entry
control emits the body in lookup. The twelve-unit build emits it in entry.
The names-unit build contains two matching 1,093-byte functions with
different section positions. Both are retained. These compiler options
and names are witnesses to the observed layout. Original type and flag
choices remain uncertain.

[Replay](replay.py) applies 125 PLT32, 128 GOTPCREL and ten PC32 fields,
checking all 25,147 placed code bytes without masks. The 320 switch
entries come from compiler section relocations and must land on decoded
instruction boundaries. Each constructor's parsed exception table is
69 bytes. The previous 72-byte interval includes three following zero
bytes, checked separately against the node. The comparator checks all
six unwind fields and preserves call frame padding. The secondary pair
comparisons use only decoded four-byte RIP and external branch fields.
Pairwise agreement alone gives no compiler credit to helpers. The target
supplies placement addresses. Full recursive helper identity remains open.

## Offline reproduction

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-vote-maps
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_vote_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) includes the clean rebuild, saved-record
replay and corruption tests. Tests also compare code and switch bytes
with the [earlier placement](../RE-001-i3906-vote-upload-placement/).
