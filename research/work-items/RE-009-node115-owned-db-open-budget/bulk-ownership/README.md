# RE-009 storage #3910 · Transfer surviving handles to the result tree

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c0acc561e18ac1e25ee75cb50f9c8806c3380048. MIT Rust in
src/node115-owned-db-open/family.rs. Cargo.lock unchanged.

## Evidence

Change types: non-ui

Proof of change: Previously open_database returned the intermediate raw
map directly. It now shares open_with_families, consuming that map and
collecting the surviving words into a second tree after the database
check and path copy. The original API uses an identity conversion.
A caller can now install a handle owner once per surviving key. Native
words lost on duplicate insert or rejected open do not reach the wrapper.

ELF VA observations extend ../open-result. At 0x3d5faad the caller
passes the iterator to 0x5c409d0. Vector collection via 0x5c416e0 and
0x5c40870 reads node+0x110+8*i into pair+24. Zero returns the empty map,
one bypasses sort, 2..20 use 0x5c3fc00 and 21+ use GOT 0x64ec448 →
0x5c41320. 0x5c40ac9 calls 0x5c3f1b0 on 32-byte pairs. The builder
reads +24 at 0x5c3f37d and stages it through +0x10 of the pointer/length/
word triple. It stores stack+24 at node+0x110+8*i on ordinary and full
node paths (0x5c3f40e and 0x5c3f579). The equal-key path calls the handle
destructor at 0x5c3f2f5, inferred unreachable with unique map input.
Rebalancing moves values too (0x5c3f8f3, 0x5c3f914).

The sort and collection cleanup calls at 0x5c41437 and 0x5c4180e reach
distinct 136-byte FDEs at 0x5c41140 and 0x5c41650. Both load the pair
word after optional key release, call through 0x64e20a0 → 0x5d343c0,
advance by 32 and eventually release vector storage. The native helper
dispatches through vtable+8 on non-null inner pointers then tail jumps
to 0x63f0d80 with size eight. Actual vtables remain unresolved.

## Comparison

Test results: 3,008 synthetic opens matched at both optimization levels.
The flat oracle uses the earlier default and duplicate rules, observed
capacity and sort transitions, byte order and one owner per final key.
It checks descriptor releases, wrap order, output and owner drops through
1,025 input names including empty strings, UTF-8, errors and zero words.
Six previous replays matched. Cargo 18 passed and Python 14 passed.

Runtime logs: tests.log and offline.log. Each placement line contains
JSON with compiler hex, body hashes, raw differing offsets, bindings
and size. Five complete FDEs, zero raw equal, five equal after placement.
Reject first byte, first displacement and last byte flips per body.
No masks. Destinations are observed, not independently predicted.
New controller candidates are the two Vec pair drops above (127/136
raw each, offsets 30,37,117). Classify conservatively as rust-core
drop glue specialized for the storage owner. The fold, dying_next and
small sort are already registered dependencies. Panic locations and
external functions are placement inputs, without full data closure.

The prior wave5 census record 279 supplies the independent alloc
builder. All 32 recorded relocations placed yield 2168/2168. Fresh
codegen.rs uses an unlinked allocator and handle ABI fixture. Its
bulk_push and two from_iter extents are 2184, 422 and 354 against
2168, 416 and 340. These remain unmatched. No truncation or first-party
byte credit. No captured execution, native library calls or gate request.
Next verify pending iterator disposal at 0x5c3f100.

## Reproduce

Repository root, work/index, Python 3.12, Capstone 5.0.7, binutils 2.42,
rustc 1.95.0. replay.py contains both compiler invocations and flags.
Two runs yielded identical logs.

```sh
d=research/work-items/RE-009-node115-owned-db-open-budget
for i in bulk-ownership descriptor-collector default-insertion family-names family-call family-map open-result; do
  python3 "$d/$i/replay.py" | diff - "$d/$i/offline.log"
done
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
```
