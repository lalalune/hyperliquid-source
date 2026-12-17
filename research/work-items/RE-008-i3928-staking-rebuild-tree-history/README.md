# RE-008 #3928: native tree history selection for unregister

Component: staking. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `32d4ba6fa` (fresh origin/main). Independent MIT Rust addition:
`src/node115-validator-unregister/tree_history.rs`. No gates or registries change.

## Missing implementation and scope

`RE-010-node115-validator-unregister-source` supplies the owned unregister
transition, but requires logical history rows. Prior worker commit `2f23c3a6a`
adds compact-ring reading and explicitly leaves native tree selection open.
The existing crate has no tree snapshot reader. This increment supplies that
reader, including rightmost descent and empty-root/leaf handling, and composes
its actual result with unregister and replacement of an existing follow-up.
The prior worker's epoch search and tree iterator comparison packets concern
other layouts/callers and are not repeated here. The current seed catalogue
has zero address seeds. All byte-window shards were checked: none covers the
retirement helper entry at `0x3c36ba0`.

The new file is a reusable module by path, following compact_history.rs.
The existing lib.rs is hash-pinned by prior evidence and remains untouched.
Public-crate export and production caller wiring remain open; this is an
implemented data helper, not a claim of integrated native unregister execution.
No shared alt-chain implementation is changed.

## Observations

All addresses are original ELF virtual addresses. `bounds.json` binds complete
FDEs `0x3c36ba0..0x3c374dd` and `0x3c3d480..0x3c3f412`; replay fully decodes
both and validates internal direct branch destinations against instruction
boundaries. `original.tsv` retains 59 relevant instructions and their 318
original bytes, including the out-of-line height-divisible-by-eight path.
This is bounded inspection, not a whole-node xref census.

The retirement helper reads state +0x48. NEG overflow selects the tree for
exactly `0x8000000000000000`; tree root is +0x50 and height is +0x58.
Null root branches to a zero key. Nonzero height follows `height % 8` edges,
then groups of eight, each loading a u16 count at node +0x37a and child pointer
at node +0x380 + 8*count. The leaf count is read at the same offset. Zero
count yields zero; otherwise the key load is at node +8*count, **not**
node +8*(count-1). This reflects keys beginning at +8. The global length
word at state +0x60 is not used on this tree branch.

Caller edges inside the selected action FDE are `0x3c3e77b` and `0x3c3ea49`.
The unregister edge at `0x3c3e77b` is followed by the accepted `0x1a2` output.
The other edge serves a different action context and does not expand scope.
No external calls occur in the selected tree-descent blocks. Set/map mutation,
allocation, cleanup, diagnostics and other helper branches are inherited
logical behavior, not closed native dependencies in this packet.

## Implementation, assumptions and checks

The Rust reader accepts a 32-byte native descriptor and a resolver from opaque
snapshot addresses to borrowed bytes. It returns the actual final key; the
resolver supplies storage only, never a precomputed business result. It uses
safe slice reads and neither dereferences native pointers nor executes target
code. The tree capacity of eleven keys is an adapter invariant consistent with
the existing B-tree layout. Bounds and wrong-representation errors are local
adapter errors, not inferred target error behavior. Valid native allocations
cannot wrap their address when adding the leaf offset; that native null/wrap
check is represented by safe resolved slices instead.

10,368 fixtures span heights 0–17 (including 7/8/9 and 15/16/17), all counts
0–11, varying count on each descent, empty leaves and four key values
0, 1, 2^63, 2^64-1. Decoy child addresses and preceding keys distinguish
rightmost descent from a wrong edge or off-by-one read. Seven adapter boundary
checks cover null root, wrong tag, truncated count/child data, oversized count,
unresolved root and null child. Null root avoids resolution even with maximal
height. Fixtures are synthetic path snapshots; sparse/zero-count internal
shapes and decoy key ordering do not claim production reachability. Ordering,
nonselected branches and whole-tree invariants are not validated by this API.

The Python oracle derives count offset, child offset/scale and key shift from
actual decoded operands, traverses independently generated fixtures, and
checks every Rust result. Each result is then passed to existing unregister;
checks verify accepted status, validator removal, related-key insertion and
follow-up replacement with the same history key/action key. Wrong preceding
key and wrong child-edge oracle controls distinguish 9,504 and 9,792 cases.
Actual Rust source mutations are also compiled: preceding-key produces wrong
output; wrong-edge fails the fixture assertions. 318 byte corruption controls
reject changed instruction pins independently of outer digest checks.

Two fresh rustc 1.95.0 builds instantiate the actual reader via candidate.rs.
The complete object repeats byte-for-byte (1,144 bytes, hash in offline.log).
Its only object relocation is an EH-frame reference to recover_history_key;
there are no code call relocations in that monomorphization. This adapter is
not the complete 2,365-byte retirement FDE; no target-byte identity, masked
comparison, matched-byte credit or full ABI equivalence is claimed.

## Reproduce and validation

From repository root, with Python 3, Capstone 5.0.7, binutils and rustc 1.95.0:

```sh
python3 research/work-items/RE-008-i3928-staking-rebuild-tree-history/replay.py
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-validator-unregister/Cargo.toml
cargo +1.95.0 test --offline --locked -j2 --release --manifest-path src/node115-validator-unregister/Cargo.toml
rustfmt +1.95.0 --edition 2021 --check src/node115-validator-unregister/tree_history.rs research/work-items/RE-008-i3928-staking-rebuild-tree-history/checks.rs research/work-items/RE-008-i3928-staking-rebuild-tree-history/candidate.rs
make doctor verify
```

Replay requires no arguments and writes only temporary files under ignored
work/. It authenticates the target, records exact compiler version, performs
two fresh builds and both source mutations, and never rewrites tracked files.
Compiler options: edition 2021, opt-level=3, codegen-units=1; builds are serial.
Existing crate Cargo.lock has no external dependencies. `offline.log` preserves
original replay output. `validation.txt` records exact checks and outcomes;
verbose baseline/final logs remain under work/worker36-round5/.
No inventory or literal interpretation changed; make reproduce is not needed.
The coordinator owns final full-suite/catalogue verification.

Remaining gaps: public API wiring, native pointer/ownership ABI, complete
retirement helper identity and dependencies, full-action integration and
whole-ELF identity. Next close native mutation dependencies after this newly
implemented tree selection, retaining separate compact/tree evidence. No
full-scope gate is claimed.
