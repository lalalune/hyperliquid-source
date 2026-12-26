# A shared iterator accounts for both vote-seed drop bodies

RE-001 #3906, foundation. Linux x86-64 node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [seed probe](README.md) left two helper mismatches in the same
function. Can a single object supply both helper bodies and the Result
unwind edges? The [collections census](../RE-002-node115-collections-monomorph-census/)
and [p05 drops](../RE-001-node115-rust-core-p06-p05-drops/) separately
archived qualifying bodies. The [finite placement](../RE-002-node115-btree-drop-placement/)
selects the tree's callee using target bytes. This experiment tests whether
one compiled definition can serve both callers.

## Controlled builds

[The layout probe](pair.rs) takes addresses of drop glue for a Result, its
tree and its owning iterator. Removing just the iterator root at LLVM
inline threshold 100 reproduces **both** original miss hashes in
[offline.log](offline.log). Keeping the root and restoring the default
threshold does the same. With both changes in place, two fresh objects
agree byte for byte. Each contains both archived body hashes.

| Drop entry | No iterator root | Default threshold | Both changes | Raw equal |
|---|---:|---:|---:|---:|
| `0x3930730` tree | 201 | 201 | 96 | 94/96 |
| `0x3f375c0` Result | 193 | 193 | 294 | 269/294 |

For the positive build, both PLT32 relocations at tree +87 and Result
+231 select the same local IntoIter drop section. Each field has addend
−4. In the capture, the calls at `0x3930786` and `0x3f376a6` both reach
`0x393cba0`. The Result body constructs the iterator inline. The tree
helper performs the same setup in its own frame. The iterator has two
32-byte endpoint states and an 8-byte length. The outer seed passes
RSP+96 to the tree helper at `0x3f6d371`. Its two cleanup calls pass
RSP+152 to Result, where the corresponding tree starts at receiver+80.

The [replay](pair.py) checks all eight relocation fields and their symbol
classes, uses the observed target bindings, and compares both whole FDE
bodies after placement. The [log](pair.log) includes unplaced hashes,
target operand bytes and eight single-bit displacement controls. There
is no new coverage claim or independent prediction of code addresses.

## Unwind distinction

The Result object's 21-byte language-specific data area matches the
capture before three alignment bytes. The call-site table resolves
different obligations for the three paths.

| Child | Seed call → pad | Result call → pad |
|---|---|---|
| Tree or iterator | `0x3f6d371` → none | `0x3f376a6` → none |
| Ring | `0x3f6d37d` → `0x3f6d44b` | `0x3f37654` → `0x3f376c2` |
| I/O | `0x3f6d3a2` → `0x3f6d430` | `0x3f37670` → `0x3f376b5` |

Both ring pads release capacity times 96 if capacity is nonzero. Both
I/O pads release 40 bytes. The two calls **into** Result at `0x3f6d47b`
and `0x3f6d48d` lie in the seed's action-1 range with pad `0x3f6d49a`.
So absence of a local pad at the inner iterator call says nothing about
the enclosing caller's action.

The model uses an outlined ring operation and an I/O release stand-in
to expose the caller layout. The panic branches only keep calls
unwind-capable. The experiment selected the threshold empirically.
It cannot identify the production flags, original field types or callee
implementations. Only the two callers and Result call-site bytes are
compared to object sections. Nothing was linked or executed.

Next compare the shared iterator body itself at `0x393cba0`.

## Reproduce

From repository root with the pinned #115 artifact, source reference
`e558ef9e57044b574eaedf34351c5647cdc0fb97`. Tested on macOS arm64 with
Python 3.14.5 and rustc 1.95.0 targeting x86_64-unknown-linux-gnu.
The unit test reads existing archives and checks the target tables.
The four-object run additionally checks the shared local section, object
exception table and both negative builds.

```bash
p=research/work-items/RE-001-node115-foundation-json-destination-vote-pair
o=$(mktemp -d)
for mode in a b no_iter default; do
  set -- --edition 2024 --target x86_64-unknown-linux-gnu --emit=obj -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=true
  if [ "$mode" != default ]; then set -- "$@" -Cllvm-args=-inline-threshold=100; fi
  if [ "$mode" = no_iter ]; then set -- "$@" --cfg without_iter; fi
  rustc "$p/pair.rs" "$@" -o "$o/$mode.o"
done
python3 -B "$p/pair.py" "$o"/{a,b,no_iter,default}.o | diff -u "$p/pair.log" -
python3 -B -m unittest discover -s tests -p test_vote_drop_pair_115.py
```
