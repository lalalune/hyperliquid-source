# RE-011 · #3917 · Where the bridge ends in block finalization

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `abef5b56884`. Static parsing and disassembly only.

## Question

Why did the progress table include an unmatched 389th bridge function
when the [identity audit](../RE-011-node115-agy-bridge-identity-closure/)
counted 388 first-party windows? The [mapped inventory](../RE-011-node115-bridge-mapped-inventory/)
includes `0x5486720..0x54897e0` as a source-cited helper. Its collector
included unregistered FDEs named in bridge source comments. The
[drain implementation](../../../src/bridge/src/finalized_withdrawal.rs)
cites the enclosing function to explain its flag and call arguments.

## Static observations

* In the [larger application path](../RE-009-node115-abci-fast-application/)
  starting at `0x5a06600`, calls at `0x5a067ad`, `0x5a06af4`, `0x5a06db6`
  and `0x5a077e1` reach the begin, delivery, end and post-apply functions.
  The third destination is exactly `0x5486720`. The caller loads a Location
  for `l1/src/abci/engine.rs:262:17`.
* The end function calls through GOT slot `0x64ebc78` at `0x5488eab`.
  Its relocation resolves to the recorder drain at `0x51fd0d0`, inside
  the bridge evidence. The direction is from block finalization into the
  recorder. This does not assign every caller of the recorder to bridge.
* The other application path at `0x5a04e40` calls `0x54897e0` at
  `0x5a055b0`. Both end functions load the **same two Location objects**
  for `l1/src/exchange/exchange.rs:607:17` and `l1/src/evm/hyper_evm.rs:120:17`.
  The [records](records.json) include the exact operand bytes, slots and
  destinations. Locations support the call-chain evidence. They alone
  would not establish ownership.

## Scope decision

Treat the enclosing 12,480-byte end function as a **caller** in bridge.
Its implementation remains unmatched, tracked in both the
[ABCI](../RE-009-node115-abci-mapped-inventory/inventory.tsv) and
[exchange](../RE-010-node115-exchange-mapped-inventory/inventory.tsv)
inventories at the same extent. Which of those two owns it remains
[open](../RE-009-node115-abci-call-target-closure/). No function moves
between registries, and the recorder's scope is unchanged.

The [new table](inventory.tsv) retains all 365 rows of the earlier map
and adds the pinned gate lists. Membership columns distinguish the
424 counted functions and 388 first-party windows. Their union has 425
starts. Together with the older map there are 574 distinct starts, all
checked against #115 unwind extents. Only `0x5486720` carries the caller
classification. The existing catalogue rules continue to count registered
functions under their registered module or dependency. This supersedes
the old **inventory scope** for the module table only. It adds zero matched
bytes and does not alter any acceptance gate.

## Reproduce

Run from the root with the local capture, Python, Capstone and NumPy.
The verifier checks the complete linear decode of the four FDEs and the
six selected calls and five Location operands. It makes no claim about
all callers or reachability of every decoded instruction. In-memory flips
of the end call, drain slot and two Location operands must all fail.
The [offline log](offline.log) records those checks.

```sh
p=research/work-items/RE-011-node115-bridge-owned-inventory
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

Pass `--write` to regenerate both tables from the pinned inputs.
