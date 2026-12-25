# RE-002 (11389): drop glue for Option<ValidatorL1VoteAction> at 0x46e91d0

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: no captured binary was run and nothing touched the network.

## Result

One complete `.eh_frame` `.text` FDE, **0x46e91d0, 20 B (18 B raw-equal)**, matches
`core::ptr::drop_in_place::<Option<ValidatorL1VoteAction>>` built by rustc 1.95.0 in every byte outside its one
4-byte PLT32 field (the `jne` to the vote drop). That field was not filled from the target; the census resolves it
and checks that it lands on 0x46ee610, whose 82 bytes equal the compiled `drop_in_place::<ValidatorL1VoteAction>`
outside relocations (that window is registered by RE-005-node115-wire-high-vote-drop and is not credited here).
The window is newly registered (id `node115-i11389-option-vote-drop-46e91d0`, shard
`research/byte-windows/vendored-p18-option-vote-drop.json`), component `action-wire` with
`dependency: rust-core` like its callee: compiler drop glue for a first-party decoder type, not first-party credit.
`ValidatorL1VoteAction` is the existing type in `src/node115-alt-trading-action-deserialize/src/vote_global.rs`;
this packet does not change it.

## Observations (`offline.log`)

- 0x46e91d0 compares the first word with 0x8000000000000014 and returns on equality, else tail-jumps to 0x46ee610.
  The vote drop maps the first word through the outcome niche, so 0x8000000000000014 is the next free niche value:
  the `None` of an `Option` around the vote.
- No direct call or jump reaches 0x46e91d0. The only reference is the RELATIVE slot 0x64940f0, the first word of a
  vtable whose next two words are size 0xb0 and align 8, followed by 0x4513a70, 0x4512af0 and 0x46ec7c0. Our own
  harness asserts that `Option<ValidatorL1VoteAction>` has size 0xb0 and align 8 (the harness runs; node 115 does not).
- The three method slots carry labels from other packets that do not fit this type (identical-code folding is the
  likely reason). The trait behind the vtable is not identified here; no claim is made about it.
- The byte pattern (movabs 0x8000000000000014, cmp [rdi], jne, ret) occurs once in `.text`: no copies.

## Build settings that decide the bytes

- With only the two vote drops referenced, the vote drop inlines the outcome destructor (864 B instead of 82 B),
  while the Option drop stays 20 B. The harness therefore also takes the `OutcomeDeployOperation` drop and a
  `BTreeMap<SettleOutcomeArgs, ()>` drop, the companions RE-005-node115-wire-high-vote-drop uses for the same
  reason. Build device, not a claim about the original build graph.
- ThinLTO, codegen-units 16, opt-level 3, overflow checks, jemalloc, CARGO_INCREMENTAL=0, vendored path crates
  locked in `harness/Cargo.lock`.

## Reproduce

Rust 1.95.0, Python 3.11+, capstone and pyelftools as for RE-002-i3929-pair-store-json-seq (whose census this one
reuses).

```sh
p=research/work-items/RE-002-i11389-option-vote-drop
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/census.py --verify
CARGO_TARGET_DIR="$TMPDIR/ovd" python3 -B $p/census.py --verify --rebuild
python3 tools/run_tests.py --only tests/test_i11389_option_vote_drop_115.py
```

## Not covered

The vtable trait and methods, the code that builds or drops the boxed value, and the other users of the 0xb0-byte
type. No gate change.
