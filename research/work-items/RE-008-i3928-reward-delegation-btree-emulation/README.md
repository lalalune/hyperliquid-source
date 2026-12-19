# RE-008 #3928: does the reward-delegation chain 0x3c37ae0 -> 0x3c34fd0 match `delegate_rewards` when its state maps are B-trees?

- Component ID: `staking` (issue #3928), crate `src/node115-staking` (`rewards.rs`
  `DelegationState::delegate_rewards`, `delegation.rs`, unchanged; `tests/reward_delegation_body_115.rs`
  gains `reward_delegation_body_btree_maps_match_target_vectors` over this packet's table).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `60bb9a2e11` (lane base). No reference source was used.
- Claim status: node layouts, call targets, demotions, every result, status, row and post-state in
  `vectors.tsv` are **observations** from interpreting target bytes with `tools/x86_115.py`. Field roles
  are **inferences** carried from `RE-008-i3928-reward-delegation-emulation` and the packets it cites.
- Scope included: the loop `0x3c37ae0` and the delegation `0x3c34fd0` (directly, 33 cases) and end to end
  from the distribution body `0x422abf0` (16 cases), with the L1Map large form (header word 0 =
  `0x8000000000000000`, root, height, length) in the maps the ring packet kept as rings: active stakes
  `+0x10`, profiles `+0xd0`, user delegations `+0xf0` and their inner maps, validator delegators `+0x110`
  and their inner record maps, pending withdrawals `+0x268`, runtime rows `+0x288`. The 20 callees the
  B-tree forms add are in `emulate.py` `REAL` (each checked against its exact FDE) and all are entered:
  the four entries' B-tree -> Vec collectors (`0x3dbd700`, `0x3db4610`, `0x3dba1f0`, `0x3dbcc20`), their
  dying iterators and ring rebuilds, the tree vacant inserts and leaf splits (`0x370aa20` -> `0x34fc380`,
  `0x370a030` -> `0x34c2240`, `0x3711670` -> `0x34ce260`, `0x3708bb0`), `Iter::next` `0x37c3960`, and the
  `+0x110` ring growth `0x4560cc0` (slot `0x64eacd0`) -> `0x43bbb80` (slot `0x64e6500`).
- Stubs (contracts only): those of the ring packet (allocator, deallocator, memcmp/memmove, qty recorder,
  the clock and metrics of `0x422abf0`). Packet-local decoding: none new.
- Scope excluded: B-tree `+0x228` (covered by the ring packet's `bal_tree_*` rows), `+0x48` history and
  `+0x208` (covered for `0x422abf0` by `RE-008-i3928-reward-distribution-btree-emulation`), undelegate
  modes, unwind paths, byte identity.

## Reproduce

From the repository root (Python 3.12, rustc/cargo 1.95.0). The binary is read, never executed.

```sh
p=research/work-items/RE-008-i3928-reward-delegation-btree-emulation
python3 -B $p/emulate.py            # re-derive vectors.tsv, compare, twin check, 8 byte-patch controls (~3 min)
python3 -B $p/emulate.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-staking/Cargo.toml --test reward_delegation_body_115
sh $p/mutants.sh                    # 8 Rust model mutants must fail the B-tree test alone
(cd $p && sha256sum -c MANIFEST.sha256)
```

`emulate.py` imports `../RE-008-i3928-reward-delegation-emulation/emulate.py` (harness, cases, output
format) and `../RE-008-i3928-reward-distribution-btree-emulation/emulate.py` (tree shape splitter); both
are pinned by their MANIFESTs. It replaces only the state builder and the post-state reader.
`offline.log` holds the output of these commands.

## Evidence

Node layouts (`BTreeMap<[u8; 20], V>`, 11 slots). Three arrangements occur; the bytes `check_static`
pins are listed:

| Map | `\|V\|` | arrangement | values | parent | keys | len | edges | target bytes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `+0x10` active, `+0x268` pending | 0x10 | values first | +0 | +0xb0 | +0xb8 | +0x196 | +0x198 | `0x4225a78`, `0x4225a7f`, `0x4225a8b`, `0x3c356ea`, `0x3c356fd` |
| `+0xf0` user delegations | 0x20 | values first | +0 | +0x160 | +0x168 | +0x246 | +0x248 | `0x3dbd83e`, `0x3dbd85a` |
| `+0x288` runtime | 0x1c (align 4) | keys first | +0xe4 | +0 | +8 | +0x21a | +0x220 | `0x3c354d9`, `0x3c354dd`, `0x3c354e9`, `0x3c3556e` |
| `+0xd0`, `+0x110`, inner maps | 0x58, 0x28, 0x18 | parent first | +8 | +0 | after values | | | as the distribution B-tree packet |

The `+0x288` ring rows carry the same 0x1c-byte value at row `+0x14` (no padding), so the runtime flag
is value `+0x18` in both forms (`cmpb $0x0,0x18(%r15)` at `0x3c355cb`).

Observed behaviour (49 cases: 33 direct, 16 end to end; per-row statuses `0x1a2`, `0x10b`, `0x10c`,
`0x95`):

1. Read-only maps (`+0x10` search in `0x3c34fd0` and its add in `0x4225a30`, `+0xd0`, `+0x268`, `+0x288`)
   are searched in tree form in place and keep their form.
2. The four entries `0x3cce6e0` (`+0x110`), `0x3cd4220` (`+0xf0`), `0x3cc7c40` (inner delegation map) and
   `0x3ccd210` (inner record map) demote a B-tree of fewer than 32 rows to a ring before inserting
   (`cmpq $0x20` at `0x3cce70d`, `0x3cd424d`, `0x3cc7c6d`, `0x3ccd23d`), as `0x3cd7640` does for `+0x228`.
   Only maps the call enters are demoted: inner trees of users and validators the rows do not touch stay
   trees (`shapes` column, e.g. `dlg_inner=btree0/ring`).
3. With 32 or more rows (the `large_tree_*` cases: 34 filler rows per map and 33 per touched inner map)
   every map stays a tree and new keys are inserted with leaf splits; each `large_tree_*` row is identical
   to its `large_ring_*` twin (same contents, rings) in result, rows, statuses and post-state.
4. In every `tree_*` case the statuses and writes equal the model's, as the ring rows of the same
   contents do (refusals `0x95`, `0x10b`, `0x10c`, key-sum saturation, the 65-key local B-tree,
   end-to-end lockup bonus). 168 delegation calls ran: `0x1a2` x142, `0x10b` x13, `0x10c` x6, `0x95` x7.

Byte-patch controls (8/8 detected; rows changed):

| Control | Rows changed |
| --- | --- |
| `+0x110` entry demotion threshold 32 -> 0 `0x3cce710` | 22 |
| `+0xf0` entry demotion threshold `0x3cd4250` | 22 |
| inner delegation entry demotion threshold `0x3cc7c70` | 17 |
| inner record entry demotion threshold `0x3ccd240` | 21 |
| pending value base -0x10 -> -0x8 `0x3c35700` | 3 |
| runtime value base 0xc8 -> 0xcc `0x3c354ec` | 3 |
| active value base in `0x4225a30` -0x10 -> -0x8 `0x4225a8e` | 33 |
| active key order `setg` -> `setl` `0x3c350cd` | 1 |

## Implementation and comparison

No model change was needed. `reward_delegation_body_115.rs` replays both tables with the same comparison
(result, rows, statuses, post-state; the `shapes` column is target-only). Rows named `<form>_<ring case>`
inherit the ring case's unmodelled-notes exemption. All rows agree. `mutants.sh` runs the ring packet's
eight model mutants against the B-tree test alone; each fails it (`key_sum_wraps` needs
`tree_key_sum_overflows`).

## Results and limitations

- 49 emulated cases over B-tree forms, 20 added callees entered, 8/8 byte controls, 12 tree/ring twins
  identical, 8/8 Rust mutants killed by this table alone. No progress gate is requested and no byte
  window is added.
- Finding: the delegation chain is container-form independent in everything it writes; the forms differ
  in node arrangement (three layouts above) and in the demotion of small trees by the entries it calls.
- Not executed: undelegate modes, B-tree `+0x48`, unwind.
- Next question: the B-tree-to-ring branch of the local map at the top of `0x3c37ae0`'s loop
  (`0x3c37bfd..0x3c37c0f`) is still unreachable in one call; find a caller state that reaches it or
  show it dead.
