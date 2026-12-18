# RE-008 #3928: unregister native snapshot preflight

Component: staking. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2d65fbbc2`; final fetched main `e4a078f0b` had no intervening changes
under validator-unregister or validator-epoch-ring. Static analysis only.

## New implementation and overlap

`src/node115-validator-unregister/native_preflight.rs` independently implements
the native descriptor reads that precede unregister mutation. `inspect` takes
the two 32-byte descriptors, a twenty-byte action key, and a stable resolver.
It returns Blocked, MissingValidator, or Ready with the copied related key.
It handles compact rings and multi-level trees directly; callers need not
materialize owned BTreeMaps or supply precomputed gate results.

The existing owned `unregister` already implements logical gate precedence.
The existing compact-history and pending `4c4f9482e` tree-history work read a
different descriptor (+0x48). This increment does not repeat those helpers.
The two compact removal bodies also already have compiler identity evidence
in `RE-008-node115-lifecycle-std-callees`, so they were excluded. Inspected
`git log --all`, relevant packets, components/catalogue and seed records;
the seed catalogue has no inferred address seeds. No new coverage is credited
for existing static observations.

The new MIT module is compiled by path in the packet replay. The crate root
is hash-pinned in the earlier unregister packet; it remains untouched, as do
all pending prior modules. This is a reusable snapshot adapter, not a new
crate-root export or integration into the node.

## Original observations

All coordinates are ELF VAs, end-exclusive. `results.json` records complete
FDE extents/hashes and caller edges. `original.txt` retains compact instruction
excerpts with original bytes, decoded from the enclosing FDE starts. Complete
static facts/controls are rechecked from the existing unregister-source packet,
not copied into this directory. No source-level function boundary is invented
for the internal preflight slices.

- Parent FDE `0x3c3d480..0x3c3f412`. Blocking lookup starts at `0x3c3d61d`.
  The header at state +0x110 uses sentinel `1<<63` for the tree; null roots
  miss without consulting height or length. Tree values start at node +8,
  stride 40; keys start +0x1c0, stride 20; count is u16 +0x29e; children
  start +0x2a0. The scan compares action key against node key, stops on equal
  or greater node key, and otherwise descends edge `count`.
- Compact blocking helper `0x4554e80..0x455504b` is called at `0x3c3da8b`.
  Rows are 64 bytes with key +0 and value +24. Its physical-zero equality
  shortcut precedes binary search. Other equal keys select the last match
  in the chosen span. Search subtracts capacity from head once; the caller
  independently uses the original head plus logical index and subtracts once.
- `0x3c3dacd` checks only value word +0x20. Nonzero writes 0x144 at
  `0x3c3dadc`, before the validator lookup beginning at `0x3c3dae8`.
- Validator header is state +0xd0. Its tree values start +8, stride 88;
  keys start +0x3d0, stride 20; count is u16 +0x4ae; children start +0x4b0.
  Compact helper `0x4554cb0..0x4554e77`, called at `0x3c3dbcb`, selects
  112-byte rows with value +24. The caller applies the same one-subtraction
  physical selection. Missing writes status 0x95 at `0x3c3dd1e`.
- The successful path calls cleanup `0x3d08df0` with tag 0x95 before reading
  the related key. Prior evidence resolves that tag to a plain return.
  `0x3c3df02` and `0x3c3df10` copy sixteen plus four bytes at value +0x3c.
  Key comparisons use the existing checked memcmp import at slot 0x64dfb50.
  This adapter performs no cleanup, mutation, allocation or native calls.

## Replay and checks

From repository root on Linux x86-64, rustc 1.95.0, Python 3.12 and Capstone
5.0.7 (exact versions and input hashes in results.json):

```sh
python3 -B research/work-items/RE-008-i3928-staking-rebuild-native-preflight/replay.py
cmp research/work-items/RE-008-i3928-staking-rebuild-native-preflight/results.json work/worker36-native-preflight/results.json
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/worker36-round7/cargo-target" cargo test --offline --locked -j 2 --manifest-path src/node115-validator-unregister/Cargo.toml
```

Replay writes only ignored work/, authenticates the full target, derives the
three FDEs and two call edges, and reruns the earlier static verifier including
its 29 corruption controls. It builds the new Rust checks twice with edition
2021, opt-level=3 and two codegen units. Both test executables are byte-identical.
This is authored-build determinism, not a native-code comparison.

Each new build passes four tests: 98,428 ring oracle comparisons, 24,150 tree
or mixed-storage comparisons, plus explicit duplicate and boundary controls.
Rings cover capacity 0..19, all lengths and heads, spare bytes, hit/miss keys;
trees cover widths 0/1/2/11 and heights through three, internal values and all
child edges. Independent ordered key lists supply expected answers. Separate
validator-only reads exercise every related-key slot. Controls cover blocked
precedence without resolving validator storage, empty/null-root suppression,
missing/truncated storage, invalid count/length, differences in key bytes
0/15/16/19, duplicate pivot selection and once-offset heads. Malformed-memory
cases test the local adapter policy only.

Six compiled source mutations all fail assertions (exit 101): wrong blocking
word, wrong related-key offset, wrong validator tree value stride, wrong child
base, normalized-head reuse at selection, and reversed blocking gate. Original
output is retained in offline.log. Existing crate tests pass (six tests).
Initial make doctor verify and final make verify pass. The test driver first
had a range-pattern spacing error, then rustfmt needed skip_children=true for
its replay-local module path; both were fixed before the successful replay.
No inventory/literal interpretation changed; make reproduce was not needed.
Full-suite/catalogue execution remains with the coordinator.

## Limits and next question

Assume stable snapshots, sorted ring spans and consistent tree order/links.
The resolver and bounds checks are host policy; native corrupt-pointer behavior
is not reproduced. The height cap of 64 is also local policy. Descriptor total
length does not limit tree search. Unused data/padding and original result
payloads are not decoded. Ready is permission to proceed to the established
removal path, not native success status 0x1a2.

No source/native byte comparison, relocation-qualified identity, unwind,
allocator, whole-action or whole-ELF claim is made. No masks, registry edits or
gate changes. The next native-adapter gap is applying the selected removals
and follow-up writes with ownership-preserving representation transitions;
this read-only helper does not close it.
