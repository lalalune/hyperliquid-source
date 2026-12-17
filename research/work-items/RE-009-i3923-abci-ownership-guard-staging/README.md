# RE-009 #3923: guard staging across the ABCI state materializer

- Component: abci; static observation and conditional layout join, no gate changes.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Checkout base: `61581d340753e4efb850dac435470fb07a806c98`.
  Fetched origin/main `a3b36188d` before selection; relevant materializer,
  composer, delayer-projection and third-writer packets have no intervening diff.
- Scope: six named guard fields, their stack staging, output placement and the
  adjacent late-read region. No leaf construction, node implementation, captured
  execution, emulation, crypto, network state or persistence experiment.

## New result

The paired serializer offsets from the prior guard-layouts packet now join
actual transfers in materializer FDE `0x3c2e860..0x3c2f45b` (ELF VAs).
All six guards are read and saved before composer call `0x3c2ec16 -> 0x434b9f0`.
Their output bytes come from those saved slots, not a later source read.

| Named field | Source | Stack slot | Output |
| --- | ---: | ---: | ---: |
| funding_distribute_guard | 0x2638 | 0x10 | 0x4158 |
| funding_update_guard | 0x2648 | 0x170 | 0x4168 |
| cancel_aggressive_orders_at_open_interest_cap_guard | 0x2658 | 0x120 | 0x4178 |
| book_empty_user_states_pruning_guard | 0x2668 | 0x140 | 0x4188 |
| begin_block_logic_guard | 0x2678 | 0x160 | 0x4198 |
| hip3_stale_mark_px_guard | 0x26b8 | 0x150 | 0x41d8 |

Each row transfers 16 bytes through a load/save and reload/store pair. The six
stack slots have no intervening overlapping explicit write. All normal call
outputs are disjoint from them. Each guard output has exactly one explicit
store and is disjoint from all normal memcpy destinations. The first two
loads precede even the first memcpy; the others follow earlier prefix copies.
Thus this is six particular read times, not evidence of an atomic snapshot.

The neighboring `source+0x2688..0x26b8` is loaded at
`0x3c2f1f2`, `0x3c2f1fa`, `0x3c2f202` and stored at
`output+0x41a8..0x41d8`. These three 16-byte loads occur after both the composer
and its result copy. A reconstruction that uniformly reads this entire region
before, or uniformly after, the composer would change the observed read order.
No claim is made that any real helper actually mutates those source bytes.

## Evidence and relation to existing work

[The prior packet](../RE-009-i3923-abci-ownership-guard-layouts/README.md)
proved key/field bindings in writers `0x3c13960` and `0x2c6bee0` but left the
layout relationship open. This checker replays it and joins all 12 offsets to
six independently decoded materializer transfers. Field names are inherited
only after that replay; they are not inferred from equal offsets alone.

[RE-016 materializer](../RE-016-state-materialize-3c2e860-115/README.md)
already recovered the whole normal layout with a stubbed composer, explicitly
leaving suffix read-order separation open. Its general layout is not new here.
[RE-016 composer](../RE-016-state-compose-434b9f0-115/README.md) established the
inserted block; this packet does not repeat its body analysis. The new evidence
resolves the six named guards as early snapshots and the neighboring 48 bytes
as late reads, and independently checks the call-write footprints.

The normal continuation has no jump instructions between `0x3c2e89e` and
`0x3c2f2c3`. Saved input R14, output RBX and the frame RSP stay unchanged there
apart from balanced call mechanics. Static argument propagation identifies 16
memcpy calls and one composer call. The ELF GLOB_DAT relocation at `0x64df508`
resolves to dynamic symbol `memcpy`; this is checked, not a disassembler label.
Composer input is `input+0x1108`, result destination `rsp+0x15b0`; the last
memcpy copies 0x26d8 bytes from that slot to `output+0x1108`. This supports the
existing expansion explanation, without claiming the inserted block semantics.

`observations.json` records the full FDE boundary, body digest, all selected
sites and normal-call arguments. `instructions.tsv` retains selected raw bytes
and decoded instructions only. Full-FDE decoding checks instruction boundaries;
there is no new whole-node xref census. The source caller paths and serializer
wrapper CFG checks remain in the replayed prior packet. Component/seed records
were consulted: abci owns state serialization, and the seed candidate list is
empty. No generated inventory is changed.

## Reproduce

From the authorized repository root, with Python 3.12.3, Capstone 5.0.7 and
pyelftools installed:

```sh
p=research/work-items/RE-009-i3923-abci-ownership-guard-staging
python3 -B "$p/check.py"
python3 -O -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Ordinary replay is read-only. `--record` regenerates just observations.json and
instructions.tsv. Dependencies and their hashes are listed in observations.json.
No target code is executed or evaluated; propagation derives call arguments
from instructions without producing or evaluating target output buffers.

Checks cover 96 early guard bytes, 48 late neighboring bytes, 17 normal calls,
24 independently changed displacement operands (load, save, reload and store
for each guard), and four half-open overlap boundaries. The prior packet adds
its 36 key/callee/offset mutation controls. Explicit exceptions remain active
under Python -O. The manifest covers every authored evidence file.

## Assumptions and remaining gaps

The transfer interpretation assumes valid disjoint source/output buffers,
ordinary SysV callee preservation, normal helper returns, memcpy semantics,
and a composer confined to its established result extent and permitted inputs.
Hidden aliasing through incoming context arguments and arbitrary callee writes
are not ruled out by local argument analysis. Call-stack mechanics are assumed
balanced; unwind paths are decoded but not analyzed. Capstone omits write
access on some movups memory destinations, so the checker also classifies an
explicit first memory operand of a mov instruction as a store.

No Rust implementation or byte comparison is claimed. No normalization masks,
synthetic/transplanted bytes, full serializer identity, dynamic same-instance
ownership, concurrent snapshot guarantee, deserialization compatibility,
crash persistence or whole-ELF equivalence follows. Existing materializer
analysis supplies the broader layout context, not new completion credit.
Next substantive question: bind the caller instance through materialization
and checkpoint selection, accounting for intervening mutation before either
serializer. All completion gates stay unchanged.
