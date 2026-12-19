# RE-004: Which token does the #115 fee distributor credit, and what happens to ledger word `T` each day?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `4d6d4d4bf8` plus `f3fb472297`
  (`../RE-004-i3913-token-ledger-fields`, merged as #12347) at packet start.
- Claim status:
  - **observation**: instruction bytes and text, FDE extents, field-name strings, the dataflow
    results and every interpreted output in [cases.tsv](cases.tsv);
  - **inference**: the type names (exchange, spot clearinghouse) and reading the record byte as
    a tag;
  - **unresolved**: listed under Results.
- Scope included: the two open items of `../RE-004-i3913-token-ledger-fields`:
  - the key that the distributor `0x3c1ae50` passes to its four ledger entries (`[rsp+8]` at
    `0x3c1b287`/`0x3c1b310`), traced through both callers;
  - the record behind the three key-0 ledger calls `0x2bed98a` (in `0x2bed270`), `0x54c76a1`
    (in `0x54c6f10`) and `0x54c82a1` (in `0x54c7b10`): the reassess drivers (`reassess_fees` handlers in
    `../RE-010-node115-action-dispatch-mapped-inventory`), their per-record apply loop and the
    credit after the last batch.
- Scope excluded: the selection `0x54c2af0` that builds the records (only the stores of the
  tag and of dword `+4` are cited); the batch iterator `0x51dcf80` and the parallel collection
  `0x5b33d50`; the rest of `0x2bed270` (static only); the meaning of the tags; byte identity.

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

## Reproduce

From the repository root, Python 3.12 with capstone 5.0.7, Rust 1.95.0:

```sh
python3 -B research/work-items/RE-004-i3913-daily-ledger-settlement/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test daily_settlement_emulation
(cd research/work-items/RE-004-i3913-daily-ledger-settlement && sha256sum -c MANIFEST.sha256)
```

`verify.py` never executes the binary and takes about 3 seconds with the controls. It reuses
the sweep and transfer function of `../RE-004-i3913-token-ledger-fields/verify.py`. `--write`
regenerates `cases.tsv`, which the Rust test reads; without it the file must equal the
regenerated text. [offline.log](offline.log) holds both outputs.

## Evidence

### 1. The distributor's key (dataflow; 14 queries, 1 control)

The dataflow is that of `../RE-004-i3913-token-ledger-fields` (register and `[rsp+disp]` slot
definitions over the CFG of the FDE, direct branches only), plus one rule: a call through slot
`0x64df498` has no successor. The slot resolves to `0x141e264` (`.rela.dyn` RELATIVE), whose
21-byte FDE has no `ret` and ends in two calls and `int3`. Without the rule, the fall-through
block `0x4489be5` (also the target of `0x4489b79`) merges a dead loop edge into `0x4489baf`.

| Query | Value | Meaning |
| --- | --- | --- |
| `rdx` at `0x4489b71` (call `0x3c1a3f0`) and at `0x4489d83` (call `0x3c1ae50`) | `def@0x4489b3e` | the perp writer passes the same word, `+0x58` of its Clearinghouse argument (`meta.collateralToken`) |
| `rdx` at `0x3c10834` (first word-0 credit) and at `0x3c10bc9` (call `0x3c1ae50`) | `def@0x3c1064e` | the spot caller passes the same word, `tokens[1]` of the fill's `spot_infos` row |
| `rdx` at `0x3c1af32`, `0x3c1b0fb` (entries `0x3cd7aa0`), `0x3c1b29b`, `0x3c1b315` (credits `0x3c1a250`) | `entry:rdx` | inside the distributor all four use its third argument (`0x3c1ae64` `movq %rdx,%rbx`, `0x3c1af2a` `movq %rbx,8(%rsp)`) |
| control: `[rsp+8]` at `0x3c1af2a` | unknown | the slot is not yet written there |
| `rbx` at `0x54c80cf`, `rsi` at `0x54c85b5` (and `0x54c74cf`, `0x54c79b5` in the twin) | `entry:rdi` | the drivers' user index and `+0x5b0` are offsets of their first argument |
| `rsi` at `0x2bedbb5` | `entry:rdi` | the same for `0x2bed270` |

So every word the distributor writes (user `T`, `F`, `r`; recipient `U`; list and remainder
`U`) is in the cell of the fill's collateral token (perp) or `tokens[1]` (spot), the same cell
the volume credits use.

### 2. Names (static; 4 strings)

The ExchangeCompact serializer `0x3c2e340..0x3c2e7d5` writes `"cls"` from `+0x7c0`
(`0x3c2e3f6`, `0x3c2e414`), `"scl"` from `+0x80` with `0x3bfd020` (`0x3c2e45f`, `0x3c2e47d`,
`0x3c2e4b5`) and `"ftr"` from `+0x7d8` with the FeeTracker serializer `0x3c1cf50` (`0x3c2e4c8`,
`0x3c2e4e6`, `0x3c2e51e`). `0x3bfd020` writes `"token_fees_collected"` (20 bytes at `0x7baa2c`)
from `+0x530` (`0x3bfd18f`, `0x3bfd196`). So, for the driver's first argument:

- `+0x888` (the user index the loop probes) is FeeTracker `+0xb0`, `user_states`, as
  `../RE-004-node115-fee-tier-selection-115` read it;
- `+0x5b0` is `scl` `+0x530`, `token_fees_collected`.

### 3. The apply loop (static; 96 instruction facts, 14 FDEs)

The selection returns 0x98-byte records. The selection stores the tag byte from `[rsp+0x20]`
(`0x54c40b6`, `0x54c40ba`): 2 when the user has no trial date (`0x54c3d4d`, `0x54c3d50`), 0 at
`0x54c3e66` and 1 at `0x54c3e73`/`0x54c3e75`. Dword `+4` comes from `[rsp+0x14]` (`0x54c40bd`,
`0x54c40c1`). In `0x54c7b10`, per record:

1. tag 3 ends the batch (`0x54c8046`); this is the `Option` niche of the batch iterator;
2. the user (record `+0x80`, 20 bytes) is hashed with `0x4ef4560` (keys at `+0x8c0`/`+0x8c8`)
   and looked up in the index (control bytes `+0x8a0`, mask `+0x8a8`, entry indices below the
   control bytes, entries of 0x100 bytes at `+0x890` with the key at entry `+0xe8`); an absent
   user is inserted by `0x4ef4ce0` with an empty value built on the stack (`0x54c8369..0x54c83c4`:
   `F` None, `"T"` an empty deque);
3. entry word 0 becomes 1 and entry `+0x08..+0x80` takes record `+0x08..+0x80` (`0x54c8213`):
   user field `F` is replaced;
4. tag 2 continues with the next record (`0x54c8283`, `0x54c8287`);
5. otherwise the cell of key 0 of `"T"` (`0x54c828d` `+0xa0`, `0x54c829f` `xorl %edx,%edx`,
   `0x54c82a1`, `0x54c82a9`) is taken. With tag bit 0 set (`0x54c82b1`), word `U` (`+8`) gains
   word `T` (`+0x28`), saturating, and the carried amount is 0; otherwise the carried amount is
   `T`. Word `T` is set to 0 (`0x54c82e4`), the record dword is stored at entry `+0xc0`, field
   `l` (`0x54c82f0`), and the carried amount is added to the running total in `r15`
   (`0x54c82f9`), saturating.

After the last batch, a non-zero total is added to key 0 of `+0x5b0` through the entry
`0x4dc0cd0` and accessor `0x4da6840` (`0x54c85ab..0x54c85e5`), saturating. All four report
sites load Location `0x6487460` (`l1/src/qtys/mod.rs:835:1`).

`0x54c6f10` has the same 650 instructions: 594 identical, 25 RIP-relative operands with the same
target, 15 external calls with the same target, 15 displacements (12 distinct) that are the
`0x54c7b10` value plus `0xb70` (the user index, its hash keys, the mode byte `+0xb9a`, the DEX array and the
`+0x884`, `+0x970` fields), and one call to `0x5b33240` instead of `0x5b33d50`. The
`+0x5b0` operand is not shifted. `0x2bed270` has the same steps with other registers and its
own instances of the `+0x5b0` map entry (`0x2dbaf90`, `0x24247b0`); it is checked only
statically (22 facts).

### 4. Interpreted (58 cases, [cases.tsv](cases.tsv))

Each case runs `0x54c7b10` from `0x54c7fff` (batch length test and end pointer) to the batch
exit `0x54c8443`, then from `0x54c85ab` to the epilogue `0x54c85e8`; the same cases run on the
twin (`0x54c73ff..0x54c7843`, `0x54c79ab..0x54c79e8`) with the user index `0xb70` higher. The
harness sets the frame slots the loop reads (`[rsp+0x10]` exchange, `[rsp+0x80]`/`[rsp+0x88]`
index parts) and skips the batch deallocation and iterator between the two regions.

- **Target code:** the loop and the probe, the ledger entry `0x3cd7aa0`/`0x3f14bc0` with its
  conversions and B-tree code, and the `+0x5b0` entry `0x4dc0cd0`/`0x4da6840` with what they
  reach: 26 functions, 2,417 distinct instructions (216 in each driver).
- **Hooked:** the hash `0x4ef4560` (checks the keys and the user; returns a chosen hash so that
  two users share a control byte and bucket, and one group wraps through the mirror bytes);
  the insert `0x4ef4ce0` (checks the index parts, hash and key; appends the stack value the
  caller built and fills the control byte and slot); the allocator, memcpy, memmove, memset,
  the report slot `0x64e4ea8` (logged) and the panic slots (stop the case).

Every case equals the independent model in `verify.py` in all entries (order, `F`, ledger kind
and rows, `l`), the bytes outside `F`, `"T"` and `l` (unchanged), the total, the
`token_fees_collected` rows and both report lists:

- tag 2 replaces `F` and leaves `"T"` and `l` alone, including for an inserted user;
- tag 1 adds `T` to `U` (saturating at `u64::MAX` with one report) and carries nothing; tag 0
  carries `T`; both zero `T` and store the dword; tags 5 and 4 act as 1 and 0;
- only key 0 changes; other keys keep all six words; a missing key-0 cell is created zeroed
  (also in an empty ledger), under the same 32/64 kind policy as the other writers (a tree of
  31 rows becomes a deque, a deque of 64 rows without key 0 becomes a tree, trees of 40 stay);
- tag 3 ends the batch even when more records follow; carried totals from earlier batches are
  added; the total saturates with one report; a total of 0 leaves `+0x5b0` alone, otherwise
  key 0 is added (inserted first when absent, saturating with one report).

Controls: each of 10 one-byte mutations of `0x54c7b10` changes the outputs (tag-2 skip
inverted, bit-0 test inverted, `U` gains `F` instead of `T`, `F` cleared instead of `T`,
dword stored at `+0xc4`, end tag 2, total carry test inverted, zero-total test inverted,
map at `+0x5b8`, key register not zeroed).

## Implementation and comparison

- New `src/node115-fees/src/token_settlement.rs` (MIT, independently written): `TokenStates`
  (the `"T"` deque or tree of `UserTokenState` with the 32/64 policy), `ReassessRecord`,
  `UserEntry` (`F`, `"T"`, `l`), `apply_batch` and `credit_collected`.
- New test `src/node115-fees/tests/daily_settlement_emulation.rs`: the Rust functions reproduce
  all 58 interpreted cases (entries, rows, totals, collected map, report counts); a second test
  pins the tag rules on one cell. Inverting the bit-0 test in the Rust code fails both tests.

## Results and limitations

| Measure | Value |
| --- | --- |
| Static | 14 FDE extents, 96 instruction facts, 4 field-name strings, 650-instruction twin comparison |
| Dataflow | 14 queries hold, 1 control unknown as expected |
| Cases | 58 (29 per driver), outputs SHA-256 `b18977773f1e961bcf37199f28aebbd686b0be8c58d18b459b53d3737a945d99` |
| Target code run | 26 functions, 2,417 distinct instructions |
| Model agreement | 58 / 58 (Python model), 58 / 58 (Rust) |
| Controls | 10 / 10 instruction mutations |
| `cases.tsv` SHA-256 | `4529425956a20a15bfa0d4668003c014e16ff27eb7cc8c9185f67e01a3d71b0f` |

No progress gate is requested. This packet adds no byte window and makes no identity claim.

Answers:

- The distributor credits the same token cell as the volume credits: perp
  `meta.collateralToken`, spot `tokens[1]`.
- Word `T` (which the distributor raises by record `+0x70`) is drained once per reassess for
  token 0 only: into the user's `U` for tag-1 records, into `scl.token_fees_collected[0]` for
  tag-0 records, and not at all for tag-2 records. `T` of other tokens is not touched by these
  drivers.

Unresolved:

- What tags 0 and 1 mean: they come from the trial branch of the selection (`0x54c3d62..`),
  which this packet does not interpret.
- The writers and meanings of `C` (word 2) and the source names behind the one-letter keys.
- `0x2bed270` is checked statically only; its first argument is not named here.
- The insert `0x4ef4ce0` and the hash `0x4ef4560` are hooked; the probe that finds present users
  is target code.
