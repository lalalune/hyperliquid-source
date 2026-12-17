# RE-011: #115 fee-history base-fee parameter lookup and the HyperEVM parameters

- Component ID: `evm-rpc` (RE-011, issue #3922, `eth_feeHistory` next-block base fee)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes)
- Source commit / reference commit: base `e809b8e95`; shared interpreter `tools/x86_115.py`
  unmodified (SHA-256 `9bcfa733…a0f`, printed by `verify.py`)
- Claim status: observation (interpreted target outputs on 272 synthetic chain-spec cases,
  a build window under two fills, static facts, control results); inference (the hardfork
  condition variant names, the row qword `+0x238` being the header timestamp, the source
  names `ChainSpecBuilder::build` and `LazyLock`); unresolved items listed under limits.
- Scope included: the lookup `0x2a212d6..0x2a21414` of the fee-history future
  `0x2a1fd20..0x2a21c6d`, run with its callees as target code (chain-spec accessor
  `0x46f3eb0`, hardfork clone `0x5bd44c0`, hardfork name `0x144dcd0`, fork map lookup
  `0x2692260`); the after-loop block `0x2a213d3..0x2a21414` entered directly; the window
  `0x5bcd583..0x5bcd81d` of `ChainSpecBuilder::build` `0x5bccf90`; the static path from the
  four chain cells through the constructor `0x4345010` to that build.
  Excluded: the rest of `build` (genesis header, fork list copy, drops), the constructor's full
  fork list, the lazy initialization itself (`Once` slow path hooked), allocator internals, and
  the tail `0x2a21414..0x2a21574` (see
  [block entries](../RE-011-node115-fee-history-block-entries/README.md)).

## Reproduce

```sh
python3 -B research/work-items/RE-011-node115-fee-history-base-fee-params/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
(cd research/work-items/RE-011-node115-fee-history-base-fee-params && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3 (standard library plus `tools/x86_115.py`, `elf_index.py`, `fde_extents.py`),
rustc/cargo 1.95.0, Ubuntu 24.04 x86-64. The verifier authenticates the digest, asserts the
static facts, interprets every case under two fill bytes (about 3 s), requires `vectors.tsv`
to be byte-identical (`--write` regenerates it) and runs the controls. Random cases are
deterministic (`random.Random(0x115BF)`). The node is never executed; there is no network
access. [offline.log](offline.log) and [tests.log](tests.log) hold the run.

## Evidence

Coordinates are ELF virtual addresses; FDE ends are exclusive and re-checked.

**Accessor.** At `0x2a212d6` the lookup loads the context at future `+0x88`, passes the dword
at context `+0x3e8` to slot `0x64e2200` -> `0x46f3eb0` and dereferences the returned cell into
RBX. The accessor keeps the low byte, jumps through the table at `0x7d92c4` and returns cell
`0x64fda40`, `0x64fda50`, `0x64fda60` or `0x64fda70` for selector 0, 1, 2 or 3 when the cell's
`Once` word (+8) is 0; any other state calls slot `0x64df9f0` -> `0x5c87d50`. In the file the
cells hold Once state 3 and relocated initializer thunks `0x4354530`, `0x4354550`,
`0x4354560`, `0x4354540`, which pass 7, 8, 9 and 10 to the constructor `0x4345010` (chain IDs
996 to 999; see [network IDs](../RE-011-node115-rpc-network-ids/README.md)). The closure
`0x46e7e80` calls the initializer (`0x46e7e99`) and stores its result in the cell
(`0x46e7e9b`). A byte scan of `.text` finds 23 displacement candidates for the cells; the
16 with a RIP-relative ModRM byte are all operands of the accessor, and no absolute or
relocated pointer to a cell exists.

**Lookup** (RBX = the `Arc` allocation; the chain spec starts at `+0x10`):

| Kind | Reads | Result (RCX:R8, R10:R9) |
| --- | --- | --- |
| tag dword `+0x6f0` != 1 (constant) | `+0x700`, `+0x708`, `+0x710`, `+0x718` (`0x2a213b5..0x2a213d1`) | (`[+0x700]`, `[+0x710]`) as u128 |
| tag 1, length `[+0x708]` = 0 | immediates `0x2a21300` (2), `0x2a21306` (8), R8 = R9 = 0 | (8, 2) |
| tag 1, list at `[+0x700]`, element 0x30 | last-to-first: clone `[vtable+0x20]`, `0x2692260` on the fork map at `+0x720`; tag 6 (absent) or a tag other than 4 skips; tag 4 with the timestamp at `+0x08` <= the row qword `+0x238` (`jb` at `0x2a21398`) selects | the selected element's `+0x10`, `+0x20` |
| tag 1, nothing selected | first element (`0x2a213e2..0x2a213f5`) | first element's `+0x10`, `+0x20` |

After the loop, `0x2a213d3` re-reads the length; only a zero length takes
`0x2a21403..0x2a2140e` (8, 2). A list the loop leaves unchanged is never empty there, so that
exit is reached only by entering `0x2a213d3` directly (probe `probe-empty`).

`0x2692260` receives the output slot, `RBX+0x720` and the cloned box. It calls the hardfork
name (`[vtable+0x30]`, `0x2692282`) and searches a `BTreeMap` with string keys: root and height
at `+0x18` and `+0x20` of the passed struct (`0x269228a`, `0x269229a`), 16-byte keys at node
`+0x00`, 0x38-byte values at `+0xb8`, length u16 at `+0x322`, edges at `+0x328`, comparing with
`memcmp` (`0x26922ef`) then length. It copies the value (`0x2692357..0x2692370`) or writes tag
6 (`0x2692385`) and frees the clone (`0x26923c6`). The synthetic hardforks are
`EthereumHardfork` values (one byte) behind vtable `0x64be970` (no drop, size 1, align 1),
whose name table (`0x63f5e08`, lengths `0x45a5d0`) has 25 names from Frontier to Amsterdam.

Cases: 55 constant (all four selectors, high qwords, zero, `u128::MAX`), 215 variable with 0
to 6 entries and 0 to 25 conditions, and 2 probes. Over the 217 variable lookups and probes,
103 maps have height 0 (one leaf, or empty) and 114 height 1 (a root over two or three
leaves). Conditions use tags 0, 1, 2, 4, 5 and absent keys; timestamps include 0, `u64::MAX`
and equality with the block. Exit blocks reached: constant 55, selected 71, first entry 117,
empty list 27, after-loop empty 1 (probe). The other three cells always hold constant
sentinels, so a wrong cell would show. Every outcome is equal under fills
`0x5a` and `0xc3` of all unstated bytes (future, context, row, chain specs, list, map nodes and
the stack frame).

**HyperEVM resolution.** The constructor `0x4345010` (shared by all four cells) calls
`build` through slot `0x64ea700` with the output at `rsp+0x440` (`0x43453c5`, `0x43453d0`).
Its only stores before copying `0x880` bytes from `rsp+0x430` into the new allocation are the
strong and weak counts 1 at `rsp+0x430` and `rsp+0x438`, so the chain spec sits at `+0x10` of
the cell's allocation. In `build`, RBP holds the `memcpy` import from `0x5bcd191` on and the
output pointer is saved at `rsp+0x10` (`0x5bccfb3`). The window `0x5bcd583..0x5bcd81d`,
interpreted under both fills of the stack and output, writes the tag qword 0 at output
`+0x6e0` (from `0x5bcd5bb`), the u128 8 at `+0x6f0` (`0x5bcd5e0`, `0x5bcd5d4`) and the u128 2
at `+0x700` (`0x5bcd5f5` and the zero vector at `0x5bcd5ec`), copied at `0x5bcd815`,
`0x5bcd80e` and `0x5bcd807`; bytes `+0x6e8..0x6ef` follow the fill (padding). No other
instruction of `build` stores to `[rbx+0x6e0..0x70f]` and RBX is not rewritten after
`0x5bcd759`. Running the lookup on that output (with the two counts in front) through each of
the four cells at timestamps 0, `0x6553f100` and `u64::MAX` returns (8, 2) with zero high
qwords: 12/12 cases. All four #115 chain specs therefore use the constant kind with
`max_change_denominator` 8 and `elasticity_multiplier` 2, whatever the block timestamp or
fork map.

Supporting the condition names (inference): the constructor path inserts variant 14 (Paris) with
tag 0 and zero qwords at `+0x00` and `+0x30` (`0x5bcc94b`), and variants 15 (Shanghai,
`0x5bcc994`) and 16 (Cancun, `0x43453a2`) with tag 4 and value 0, all through `0x5bd51a0`.
`ChainSpecBuilder` inserts these as `TTD` and `Timestamp(0)`, matching tag 0 = TTD without a
fork block and tag 4 = Timestamp. Tags 1 (TTD with a fork block), 2 (Block) and 5 (Never) follow
the alloy-hardforks variant order and niche layout.

**Interpreter scope.** Everything runs as target code except `malloc` `0x6355830` (bump
allocator), the sized free `0x635de30` (checked against each allocation), the GLOB_DAT
`memcmp` `0x64dfb50` and `memcpy` `0x64df508` imports, the Once slow path `0x5c87d50` and
the allocation-failure entry `0x141e251` (both halt). `.got` RELATIVE slots, the five relocated
vtable words and the 25 relocated name pointers are served their link-time values. Each
clone is freed before the window ends. The shared decoder needed no local extension.

**Static facts** (`verify.py`, all asserted): eight FDE extents; six slots and two imports;
the four jump-table targets and cell thunks with their immediates; the three lookup call
sites; the kind compare at `0x2a212ec`; the four fallback immediates; the vtable words; the
constructor's call, stores and copy size; the closure's call and store; the build output
pointer, memcpy register and its seven calls, the four default stores, the three output stores
and the unchanged RBX; the cell reference scan; the three fork inserts.

## Implementation and comparison

- `src/evm-rpc/src/fee_history_block.rs` (MIT, independently written): `ForkCondition`
  (`active_at_timestamp`: tag 4 only, inclusive), `BaseFeeParamsKind` (`Constant`,
  `Variable` list of named entries) with `at_timestamp` (reverse search, first entry, then
  `BaseFeeParams::FALLBACK`), and `BaseFeeParamsKind::HYPEREVM` = constant (8, 2).
- `src/evm-rpc/src/handlers.rs`: `InMemoryEvmRpcBackend::base_fee_params` is now a
  `BaseFeeParamsKind` defaulting to `HYPEREVM` for every chain name (before: the bare
  `BaseFeeParams::FALLBACK`, labelled unresolved), and `fork_conditions` (default empty)
  holds the map a variable kind consults. `handle_fee_history` resolves the parameters at the
  last stored block's timestamp before the tail. For the default kind the numbers are
  unchanged.
- `src/evm-rpc/tests/base_fee_params_native.rs` (3 tests): all 272 lookup and probe outcomes
  equal the model; both build rows decode to `HYPEREVM`, all 12 `hyperevm` rows equal it, and
  `InMemoryEvmRpcBackend::new` uses it for Local, Sandbox, Testnet and Mainnet; four near-miss
  models (forward search, strict activation, no first-entry fallback, Block conditions
  active) are each rejected by at least one vector.
- `src/evm-rpc/tests/fee_history_handler.rs`:
  `next_base_fee_uses_the_parameters_active_at_the_last_block` drives `eth_feeHistory` with a
  variable kind. Over blocks 0 and 1, lookup
  `handler-cancun-active` at the last block's timestamp selects (250, 2) and tail vector
  `tail-66` of the [block entries](../RE-011-node115-fee-history-block-entries/README.md)
  gives next base fee `0x3b5dc100`; lookup `handler-cancun-pending` keeps (8, 2) and tail
  `below-target` gives `0x58`. Four wiring mutants of the handler (lookup at timestamp 0, at
  `u64::MAX`, at the first block's timestamp, or with an empty fork map) each fail this test
  while the other five handler tests in the file pass ([tests.log](tests.log)). The existing per-block
  test now runs on the `HYPEREVM` default.

**Negative controls.** Fifteen interpreter configurations must each change at least one native
outcome (all do; [offline.log](offline.log)): kind compare against 0, empty-list denominator 9,
`jae` for the timestamp compare, tag 2 compared as a timestamp, tag 4 treated as absent, the
selected denominator read from `+0x18`, the first-entry elasticity read from `+0x10`, the
constant elasticity high qword read from `+0x710`, the map search direction reversed, the two
first jump-table entries swapped, the selected cell left in Once state 3, the after-loop
immediates 9 and 3, and the build's tag 1 and denominator 9.

## Results and limitations

Metrics: 272 interpreted lookup and probe cases, 0 model mismatches; 12/12 HyperEVM lookups
return (8, 2); build window equal under two fills except 8 padding bytes; 15/15 controls,
4/4 near-miss models and 4/4 handler wiring mutants detected; 116,135 interpreted
instructions, 288 distinct addresses.

Limits: `tools/x86_115.py` models x86-64 and is not hardware; the hooks replace allocator,
import and lazy-initialization code. Chain specs, lists and maps are synthetic; the build
result is established for the window and by static facts, not by interpreting all of
`build` or the constructor. That the row qword `+0x238` is the header timestamp is inferred
from the field order next to gas limit `+0x228` and gas used `+0x230`. The constructor's full
fork map (beyond the three asserted inserts) is not reconstructed, so `fork_conditions`
defaults to empty; the constant kind never reads it. No byte comparison, build identity or
progress gate is requested.

Next question: which call in the fee-history future `0x2a1fd20` produces the row vector the
body walks (R15, stride `0x3e0`, step at `0x2a20b12`), and what does the future do when the
requested range contains a block missing from storage? The handler still skips such blocks,
a rule not established from the target.
