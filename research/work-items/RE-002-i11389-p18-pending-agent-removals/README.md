# RE-002-i11389-p18-pending-agent-removals: pretty JSON writer of the agent tracker field `user_to_pending_agent_removals`

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  ELF virtual addresses, exclusive ends. Static analysis only; the captured binary was never run.
- Issue #11389 (vendored-crates part p18). Component: exchange (caller); dependency tag: vendored-crates (published serde_json,
  chrono and alloc code).
- No gate change.

**Result.** 1 new window: `0x46591c0..0x4659f3b` (3,451 B, 3,252 B raw-equal) **matches outside relocations**. Length, every byte
outside the 50 relocation fields, the unwind program and the (empty) exception table are equal, and every field resolves to the
node address bound to its symbol (`records.json`; `offline.log`). The extent was not registered before (`overlaps.py`, `regcheck.py`).

## Observations
- Only caller: the tail jump at 0x3d2b1d4 in the serialize_field 0x3d2b1c0, which passes the 30-byte key
  `user_to_pending_agent_removals` (0x7bad4b); 0x3d2b1c0 is called from the AgentTrackerCompact writer 0x3be9d50 (exchange).
  The MessagePack writer of the same field is the registered 0x4147640 (abci), which calls the same BTree iterator 0x37ca490.
- Body: key through `serialize_key` 0x4713ba0, then a pretty array of 0x38-byte rows. Each row is written as `[user, [ ... ]]`: the
  20-byte user at +0x20 through the hex writer 0x3ee7590, then a BTree set (root +8, height +0x10, length +0x18) walked through the
  out-of-line `Iter::next` 0x37ca490 (3 calls). Each 32-byte set element is written as a pair: the 20-byte address through 0x3ee7590,
  then the field at +0x14 through `collect_str` 0x4592eb0, whose Display shim 0x46dd720 writes date, the letter T and time, as
  chrono 0.4.38 does for `NaiveDateTime` (`FormatWrapped` around its Debug output).

## Method and build devices (read before reusing)
`harness/` is a copy of the RE-002-node115-json-entry-rows harness (rustc 1.95.0, opt-level 3, overflow checks, thin LTO, serde 1.0.229,
serde_json 1.0.154, indexmap 2.7.1; package renamed `json_agent_removal`) plus chrono 0.4.38 (repository copy, feature `serde`) and one
instance `Pm<Addr, BTreeSet<(Addr, chrono::NaiveDateTime)>>`. Build: default features (the compact writers are instantiated as well),
harness codegen-units 8. The compact instance is a second user of `Iter::next`, which then stays out of line as in the node, where the
MessagePack writer is the second user. Negative controls (`offline.log`): 4 units with compact, or 8 units without it, inline
`Iter::next` and give 3,964 B. Unit count and the compact instance are build devices, not claims about the node source layout.

## Inferences
- The field is a map from user to a set of (agent address, time) pairs, written as a sequence of pairs; `Addr` and the indexmap-shaped
  bucket are stand-ins with the same size and writer. `NaiveDateTime` is inferred from the Display shim and the 12-byte field; the
  shim 0x46dd720 itself is not compiled or compared here.

## Reproduce

    cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i11389-p18-pending-agent-removals/harness/Cargo.toml
    python3 -B research/work-items/RE-002-i11389-p18-pending-agent-removals/verify.py --rebuild --controls

`verify.py` alone replays `bodies.bin` and `records.json` against the node. Test: `tests/test_i11389_p18_pending_agent_removals_115.py`.
`verify.py` is the RE-002-node115-json-entry-rows verifier, unchanged.
