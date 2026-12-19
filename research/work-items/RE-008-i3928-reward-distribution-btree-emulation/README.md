# RE-008 #3928: does the distribution body 0x422abf0 match `distribute_staged_rewards` when its maps are B-trees?

- Component ID: `staking` (issue #3928), crate `src/node115-staking` (`rewards.rs`
  `StagedRewardState::distribute_staged_rewards`, unchanged; `tests/distribute_body_115.rs` gains a
  second test, `distribution_body_btree_maps_match_target_vectors`, over this packet's table).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `5de5e7f0fb` (lane base). No reference source was used.
- Claim status: node layouts, call targets, which callee runs on which form, every result, reward row,
  post-state and freed node in `vectors.tsv` are **observations** from interpreting target bytes with
  `tools/x86_115.py`. Field roles (staged amount, commission bps, delegator `EpochMinStake`, balance and
  lockup) are **inferences** carried from `RE-008-i3928-reward-distribution-emulation`.
- Scope included: the body `0x422abf0..0x422c320` (5,936 B, exact FDE) with the L1Map large form
  (header word 0 = `0x8000000000000000`, then root, height, length) in each map the ring packet left out:
  - `+0x208` staged rewards: drained by the dying iterator `0x3905690` on the distribution path
    (`0x422aefd`), the no-history path (`0x422bdc6`) and the leftover drain (`0x422bc86`);
  - `+0xd0` profiles and `+0x110` delegations: the body's own inline B-tree searches
    (`0x422af7e..0x422b04c`, `0x422b2d2..0x422b3b1`);
  - inner delegator maps: `Iter::next` `0x37c3960`, called by the checked sum `0x434f290` and by the
    payout loop (`0x422b6f5`);
  - `+0x228` balances as a B-tree, and the ring-to-B-tree promotion inside its entry `0x3cd7640`
    (`0x387cdd0` -> `0x3db3d20`, stable sort `0x37020e0` -> `0x3ea6160`, bulk build `0x35837b0`).
  All callees of the ring packet stay on target bytes; the 11 added ones are in `emulate.py` `REAL`.
- Stubs (contracts only): the ring packet's (allocator, memcmp/memmove, clock, qty recorder `0x4524e40`,
  error sink `0x42320d0`, metrics `0x3704070`/`0x1547530`, and `0x3c37ae0`, which records its rows); the
  deallocator now records `(pointer, size)`. Packet-local decoding: the ring packet's `LOCAL_ROWS`, imported.
- Scope excluded: B-tree forms of `+0x48` history rows; the promotion's insertion-sort branch
  `0x4371920` (in `REAL`, not reached: a promotion sorts 64+ rows through `0x37020e0`); unwind paths;
  byte identity; running `0x3c37ae0` on these inputs (done for rings in `RE-008-i3928-reward-delegation-emulation`).

## Reproduce

From the repository root (Python 3.12, rustc/cargo 1.95.0). The binary is read, never executed.

```sh
p=research/work-items/RE-008-i3928-reward-distribution-btree-emulation
python3 -B $p/emulate.py            # re-derive vectors.tsv, compare, run 9 byte-patch controls (~45 s)
python3 -B $p/emulate.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-staking/Cargo.toml --test distribute_body_115
sh $p/mutants.sh                    # 10 Rust model mutants must fail the B-tree test alone
(cd $p && sha256sum -c MANIFEST.sha256)
```

`emulate.py` imports `../RE-008-i3928-reward-distribution-emulation/emulate.py` (harness, stubs, local
decodes) and through it `../RE-008-i3928-jailing-body-emulation/emulate.py`; both are pinned by their own
MANIFESTs. It first runs the ring packet's 51 cases to measure which body instructions only the B-tree
forms reach. `offline.log` holds the output of these commands.

## Evidence

Node layout. Every map is `BTreeMap<[u8; 20], V>` with 11 slots per node: parent `+0`, values `+8`
(stride `|V|`), keys after the values (stride `0x14`), parent index and length (u16), then edges. `|V|`
is the ring row's value part (ring stride - `0x18`). `check_static` ties each offset to the instruction
that uses it:

| Map | `\|V\|` | keys | len | edges | leaf / internal | target instructions |
| --- | --- | --- | --- | --- | --- | --- |
| `+0x208` staged | 0x08 | 0x60 | 0x13e | 0x140 | 0x140 / 0x1a0 | `0x39056d0`, `0x3905713`, `0x390576c`, `0x390578a`, `0x422af19`, `0x422af28`, `0x422af33` |
| `+0xd0` profiles | 0x58 | 0x3d0 | 0x4ae | 0x4b0 | 0x4b0 / 0x510 | `0x422af9e`, `0x422afa6`, `0x422afaf`, `0x422aff9`, `0x422b044` |
| `+0x110` delegations | 0x28 | 0x1c0 | 0x29e | 0x2a0 | 0x2a0 / 0x300 | `0x422b2f6`, `0x422b2fe`, `0x422b307`, `0x422b356`, `0x422b3a9` |
| inner delegators | 0x18 | 0x110 | 0x1ee | 0x1f0 | 0x1f0 / 0x250 | `0x37c398b`, `0x37c39d0`, `0x37c3a6f`, `0x37c3a8b`, `0x37c3b29`, `0x37c3b33` |
| `+0x228` balances | 0x18 | 0x110 | 0x1ee | 0x1f0 | 0x1f0 / 0x250 | as `RE-008-i3928-reward-delegation-emulation` |

Observed behaviour (43 cases: 36 distribute, 6 skip `0x8000000000000001`, 1 disabled
`0x8000000000000002`; 455 reward rows; trees of height 0, 1 and 2, empty leaves and absent roots):

1. `+0x208` is taken at `0x422acec` in either form and the field reset to an empty ring
   `(0, 8, 0, 0)`. A tree is drained in key order by `0x3905690`; the reward rows, balances, notes and
   reserve equal the ring results for the same contents. Every node is freed exactly once with its size
   (leaf `0x140`, internal `0x1a0`; `freed208=17/17` for a height-2 tree of 159 rows), on the
   distribution path and on the no-history path (`0x422bdc6`). With the reserve `None` (`0x422ac69`) or the
   context disabled, the tree is left in place and nothing is freed (`freed208=0/N`, shape `btree0/1`).
   An absent root (`root = 0`) and an empty leaf both reach `0x3c37ae0` with no rows and leave the
   reserve unchanged.
2. `+0xd0` and `+0x110` trees are searched inline with a 20-byte memcmp per key and descent by height;
   a key that is absent sends the amount (no profile) or the pool (no delegation row) to the remainder,
   as for rings. Commission rows at 10,100 and 10,101 bps read through a height-1 tree match the model.
3. Inner delegator trees are iterated by `0x37c3960` twice (the checked sum `0x434f290`, then the payout
   loop); stake selection by `last_epoch`, zero stakes, sum overflow, lockup bonus and the 2^53+3 pool
   rounding all match the ring results.
4. `+0x228` given as a B-tree: `0x422abf0` enters `0x3cd7640` with it, and a tree of fewer than 32 rows is
   demoted to a ring before the first insert (`balances_tree_small`, `balances_tree_root_none`), as the
   delegation packet observed from `0x3c34fd0`. A 42-row tree stays a tree.
5. Promotion: a ring of more than 63 rows (`cmpq $0x3f,0x18(%r15)` at `0x3cd77cf`) becomes a B-tree when a
   vacant key is entered (after the ring search `0x4556850` at `0x3cd77c1` misses): 63 rows + 1 new key stays a 64-row ring
   (`balances_ring_63_new_key`); 64 rows + a new key is promoted first (`balances_ring_64_new_key`); 64 rows
   whose keys all exist stay a ring (`balances_ring_64_existing_keys`). In `inner_tree_height2` the balance
   ring grows from 18 rows, is promoted, and ends as a height-2 tree.
6. No input tree other than `+0x208` loses a node (the `shapes` column would report `freed_<map>`).

Coverage: 922 of the body's 1,188 instructions execute here; 216 of them are not reached by the ring
packet's cases, and the two tables together reach 960. 11 of the 12 added callees are entered.

Byte-patch controls (9/9 detected; rows changed):

| Control | Rows changed |
| --- | --- |
| staged tree tag test inverted `0x422ad12` (`jne` -> `je`) | 35 |
| staged value offset 8 -> 0x10 `0x422af37` | 7 |
| dying iterator free size `cmove` -> `cmovne` `0x3905791` | 6 |
| profile key order `setg` -> `setl` `0x422aff5` | 6 |
| profile descent `jae` -> `jb` `0x422b01f` | 4 |
| delegation key order `setg` -> `setl` `0x422b352` | 4 |
| inner tree tag test inverted `0x422b420` | 31 |
| `0x37c3960` front-handle test inverted `0x37c3975` | 12 |
| promotion threshold `0x3f` -> `0x40` `0x3cd77d3` | 1 |

## Implementation and comparison

No model change was needed: `StagedRewardState` holds `BTreeMap`s, so the container form is not part of
its state. `distribute_body_115.rs` now replays both tables with the same comparison (status, rows and
the post columns staged/reserve/balances/notes/errors/observed); the `shapes` column (container forms
after the call, freed staged nodes) is target-only and is checked by `emulate.py`. All 43 rows agree.

`mutants.sh` applies the ring packet's ten `rewards.rs` mutants and runs only the B-tree test; each
fails it (`payout_credit_uncapped` needs `inner_tree_pool_rounds_up`, added for that reason).

## Results and limitations

- 43 emulated cases over B-tree forms, 11 added callees on target bytes, 9/9 byte controls, 10/10 Rust
  mutants killed by this table alone. No progress gate is requested and no byte window is added.
- Finding: the distribution body is container-form independent in every observable it writes; the
  form only changes which code runs (inline searches, `0x3905690`, `0x37c3960`) and the post-call shape
  of `+0x228` (demotion under 32 rows, promotion past 63 on a vacant key).
- Not executed: `0x4371920`, B-tree `+0x48`, unwind; `0x3c37ae0` is recorded here.
- Next question: run `0x3c37ae0`/`0x3c34fd0` after this body on B-tree `+0x110` and inner maps (the B-tree
  branches of its entries `0x3cce6e0`/`0x3ccd210` have not run), so the delegation writes are covered in both forms.
