# RE-001 #3914 · Two action settings inside the L1 vote tracker

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 16fed025d63. Static ELF analysis and offline Rust probes only.

## Which readers are these?

The [L1 inventory](../RE-001-node115-l1-shared-binary-inventory/undecided.tsv)
left two 805-byte readers at R7. The shared variant names alone are ambiguous.
[verify.py](verify.py) checks calls at instruction boundaries from UniqueKeyState
0x405be20 via QuorumStatus 0x3678140 and two routes via the vote map
0x3c7b1d0. All three reach the JSON action reader 0x4730610.

The JSON and MessagePack key selectors 0x468f3a0 and 0x468fbd0 both address
the same array of 114 distinct strings at 0x6491fa8. Their action readers
use signed offsets from 0x7d9b20 and 0x7d4794 respectively. The latter,
0x4686df0, passes a name, its length and the four variants to each visitor.

| Index | Key | JSON arm and callee | MessagePack arm and visitor | Type at address |
| --- | --- | --- | --- | --- |
| 104 | kkk | +0x1662 → 0x46b79c0 | +0x1193 → 0x2f38590 | TwapSettings at 0x7db5f1 |
| 106 | mmm | +0x412 → 0x46af290 | +0x1ca → 0x2f35580 | TrailingStopSettings at 0x7db54d |

The children use separate string selectors, 0x3fb87b0 and 0x3fb6e50, and
one object selector, 0x3f7b020. All three name the same e/n/t/m array
0x6491df8. Four relative tables account for 20 slots including errors.
The body-level evidence and independently typed Rust edges support R1
at most probable. [Both types](../RE-001-node115-ownership-rules/types.tsv)
have only T3 for action-wire through VoteGlobalAction. This identifies
payloads reached by L1. No registry move, inventory rewrite or gate change.

## Results and limits

Two Rust 1.95.0 trading-state builds with serde_json 1.0.152 gave identical
[unlinked records](objects.json). The [comparison](objects.log) follows
the actual parent relocations at +0x1668 and +0x418. All 5,991 bytes of
the parent outside 179 four-byte compiler fields agree. Its encoded CFA
program has four extra terminal no-ops in the node, checked with the
repository's instruction-aware padding rule. The two children are 744
bytes each against 805. The first fixed difference is +0x7b in both.
Range, CFA, LSDA and call sites differ. Neither child qualifies for a window.

Five distinct callees agree in frame and all 1,553 bytes outside 47 fields
across 1,741 bytes. These are the three selectors, the unit reader 0x3fd2750
and the number reader 0x3ef3110. The Rust call to the last has its field
at +0x164, versus +0x180 in the node. No linked operand identity is implied.

[replay.py](replay.py) uses the static x86 interpreter on 66 JSON inputs
per setting, each alone, under the action, under Q, and under the object
and sequence forms of UniqueKeyState. [read.rs](read.rs) checks the staged
Rust derives on the same inputs. The state uses an empty vts sequence
and projects the selected action to a comparable key. No ordering or
nonempty vote map claim follows. All 270 successes agree on tag, active
u64 and cursor. All 390 failures agree on rejection. The node is checked
for the expected action tag (124 or 126), error tag at each level and
restoration of the depth byte. The [rows](cases.json) store key, entry,
input, Rust result and observed cursor. Error cursors are diagnostic only.

The three unit strings produce 0, 1 and 2. Their object forms require null.
A bare m fails. Its object takes 0 through the tested u64 maximum with
tag 3. Overflow, negative zero, decimals, exponents and quoted numbers
fail. The replay models memcpy, error creation with positioned synthetic
errors and deallocation. It does not check diagnostics, allocation failure,
arbitrary nesting, MessagePack execution or trailing-input validation.
[Controls](replay.log) swap the two action slots and redirect e to n
in each mode table. The tests also corrupt the name and the number reader.

## Reproduction from the repository root

```sh
p=research/work-items/RE-001-i3914-tracker-modes-115
b=research/work-items/RE-001-i3914-reader-operands-115
d=$(mktemp -d work/modes.XXXXXXXX)
python3 -B "$b/build.py" "$d/one" trading-state
python3 -B "$b/build.py" "$d/two" trading-state
python3 -B "$p/verify.py" "$d/one" "$d/two"
cp -r "$d/one/trading-state" "$d/fixture"
mkdir -p "$d/fixture/l/src/bin"
cp "$p/read.rs" "$d/fixture/l/src/bin/read.rs"
RUSTFLAGS='--cap-lints allow' cargo +1.95.0 build --release --locked --offline \
  --target x86_64-unknown-linux-gnu --manifest-path "$d/fixture/Cargo.toml" --bin read
python3 -B "$p/replay.py" "$d/fixture/target/x86_64-unknown-linux-gnu/release/read"
python3 -B -m unittest discover -s tests -p test_l1_shared_tracker_modes_115.py
```

Without arguments the scripts recheck the pinned node against the saved
objects and Rust answers. Tests live in tests/test_l1_shared_tracker_modes_115.py.
