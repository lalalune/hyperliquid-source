# RE-001 #3914 · Agent tracker: writers of `user_to_extra_agents` and `user_to_pending_agent_removals`

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Components `exchange` and `abci`. No gate change.

**Question.** `AgentTrackerRmp::serialize` (`0x2897160`) calls two large open functions for its fields `user_to_extra_agents`
(`0x22304b0`) and `user_to_pending_agent_removals` (`0x2202890`). Which types and which source give these bodies?

| Start | Bytes | Raw-equal | Function |
| --- | ---: | ---: | --- |
| `0x22304b0` | 3,687 | 3,527 | MessagePack sequence of `(account, [ExtraAgent])` |
| `0x415c1d0` | 3,687 | 3,511 | second copy, called from the open exchange writer `0x3c13960` |
| `0x2202890` | 3,872 | 3,694 | MessagePack sequence of `(account, {(agent, time)})` |
| `0x2286c80` | 455 | 425 | its `(agent, time)` pair, written to the buffer of a sequence of unknown length |
| `0x41b97d0` | 455 | 424 | second copy of the pair writer |
| `0x252e4f0` | 3,449 | 3,279 | pretty JSON sequence of `(account, {(agent, time)})` |
| `0x5011ae0` | 3,449 | 3,312 | second copy of the JSON sequence |

All seven are complete FDEs, 19,054 bytes, and equal in every byte outside the relocation fields. One build with 12 units gives all of them.

## What the match establishes

- A map entry is a 56-byte slot. The account is at `+0x20`. The `BTreeSet` is at `+8`, while the `Vec` is at `+0`. A Rust struct declared
  as `(u64, V, Account)` has both layouts, because only `Vec` has a niche to move to the front.
- The iterator yields `(&Account, &V)` and serde's own tuple implementation writes it. A hand-written two-field entry type leaves
  six different instructions in one function and another stack frame in the other.
- `ExtraAgent` writes `n` (when not empty), `v` (when present) and `a`. Accounts and agents are serde newtypes over a 20-byte hash: the
  byte-array probe of `rmp-serde` fails before any hex text is made. Whether the address in `ExtraAgent` is
  the hash or the agent newtype is open: both give the same code.
- `rmp-serde` is 1.3.0: the node's overflow location `z_vendor/rmp-serde/src/encode.rs:525:17` is `buf.elem_count += 1` there, and line 527
  in 1.3.1.

## Assumptions and gaps

- The harness adds `#[inline(always)]` to `UnknownLengthCompound::from`, on the function's own line. Without it `0x22304b0` (3,703 bytes) and
  `0x2202890` (3,994 bytes) do not match; the JSON sequence and the pair still do. Whether the vendored crate has this attribute, or the
  node's larger crate reaches the same inlining by itself, is not known.
- Names (`Account`, `Agent`, `Time`, `Row`) are ours. The word at slot offset 0 or 24 is not read here; "hash" is a guess.
- `Tracker2` and `Tracker3` only give the shared element writers more than one caller, as in the node.
- Of 247 references, 193 name the same thing in the node, 27 the same function or panic site in another copy, and 27 (GOT slots, the
  unwinder, callees of another size) are open. Exception tables are not compared.
- The same build also equals `0x4d6f4d0`, `0x4d6f6c0` and `0x5310290` (12 units) and `0x5272000` (3,837 bytes, 4 units). Other tasks hold
  these addresses, so they are not registered here.

## Replay

```sh
p=research/work-items/RE-001-node115-agent-rmp-sequences
python3 $p/census.py                       # rechecks the stored records and reference addresses
(cd $p/harness && cargo +1.95.0 fetch --locked || true)   # crates only; build.sh adds the two path dependencies
bash $p/build.sh work/agent 12 && python3 $p/census.py --scan work/agent 12
python3 $p/census.py --select work/agent.pkl
```

Nothing that is compiled here is run. Next: `0x4147640` (3,663 bytes), the second copy of `0x2202890`. It differs in how the address
element of the inner pair is written.
