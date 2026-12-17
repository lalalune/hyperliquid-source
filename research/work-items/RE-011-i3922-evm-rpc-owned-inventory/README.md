# RE-011 / #3922: evm-rpc function inventory from callers and data

- Component ID: evm-rpc
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (reference graph, source paths, call targets); ownership of the two open classes is unresolved
- No gate changes. `total_function_windows` stays null. No new byte-match credit.

## Question

Which functions belong to evm-rpc, judged by what calls them and what they point at? The earlier
[mapped inventory](../RE-011-node115-evm-rpc-mapped-inventory/README.md) took every registered window with an
evm-rpc label as a member, so it could not test those labels.

## Reproduce

```sh
python3 research/work-items/RE-011-i3922-evm-rpc-owned-inventory/inventory.py
python3 tools/run_tests.py --only tests/test_evm_rpc_i3922_owned_inventory_115.py
```

Python 3.12, Capstone 5. The run takes about a minute. [offline.log](offline.log) is its raw output.

## Method

`inventory.py` decodes all 135,313 `.text` FDEs linearly. It records each direct branch that leaves its function and
every RIP-relative operand. GOT operands are resolved through `.rela.dyn`. Writable data is cut into objects at every
address that code or a relocation points at, and relocated slots link an object to functions or to other objects.

The roots are the 48 functions that load an `evm_rpc/src` panic Location, plus `0x17512c0`, which loads the method name
`eth_sendRawTransaction`. A function is listed when it is reachable from the roots and not from any other entry: init
and fini arrays, and functions or data that nothing refers to.

## Result

3,908 functions (1,811,446 B) are reachable only through the roots. [inventory.tsv](inventory.tsv) lists each one.

| Class | Functions | Bytes | Meaning |
| --- | ---: | ---: | --- |
| evm_rpc-source | 48 | 145,280 | Loads an `evm_rpc/src` Location: first-party |
| method-registration | 1 | 190 | Builds the forwarder module: first-party |
| params-object-visitor | 21 | 52,640 | Loads "struct ParamsObject with N elements": the decoder of a named-parameter request type |
| evm_rpc-referrers-only | 143 | 41,959 | All referrers are in the first two classes and no other source tree is named: owner open |
| names-other-source | 765 | 868,654 | Names a vendored crate, a fork or another first-party tree |
| unattributed | 2,930 | 702,723 | No source path and at least one other referrer: owner open |

Reachability is not ownership. The set contains, for example, storage and EVM types that only these methods decode. So
the counts bound the module and do not size it: at least 70 functions (198,110 B) belong to evm-rpc, and code in the
other classes needs its own evidence. A vendored path does not exclude first-party code either, because generic crate
code is inlined into first-party functions.

## Registry corrections

| Windows | Was | Now | Evidence |
| --- | --- | --- | --- |
| `0x14a81e0` `0x1537720` `0x15895e0` `0x17040a0` `0x1718b10` `0x1883da0` `0x1d9c750` `0x22ffec0` (584 B) | first-party evm-rpc, unknown "Pair32" type | dependency, `vendored-crates:serde_core` | Each tests byte 0 for `0x16`, the niche after the 22 `Content` variants, then drops two values through the registered `Content` drop: `Option<(Content, Content)>`. The first three are also reachable without evm-rpc, so their component is now foundation |
| `0x1e6e3c0` `0x1e74760` `0x1ec4460` `0x1f16510` `0x1f1ee60` `0x1f4cb80` (11,800 B) | foundation "JSON struct reader" | evm-rpc, named by method | Each loads the `ParamsObject` name and has one referrer, whose one referrer is the request poll of that method |

The compared bytes of these 14 windows are unchanged. Method names come from the request-to-handler join in
[whole-evm-rpc-proof](../RE-011-node115-whole-evm-rpc-proof/offline.log).

## Findings for the remaining work

- `0x14a1ed0` (24,071 B) is not evm-rpc. It decodes the operations settings struct (`slack_key` to `cg_key`) and is
  reached from the foundation settings loader `0x1568b20`. `0x157ef70` is its JSON counterpart.
- `0x2a0cee0`, `0x29eb2c0`, `0x29eb680`, `0x29ebca0`, `0x14d3cc0` and `0x158a690` are also reached from elsewhere.
- 15 of the 21 `ParamsObject` readers had no compared window when this was written.

## Limits

- Indirect calls are covered only through the data objects that hold the pointers.
- Functions called only from code without an FDE count as outside entries. A function that evm-rpc and such code both
  call would be listed wrongly.
- Two neighbouring objects with no reference to the second are treated as one. That can only remove functions from the list.

Next: match the 15 open `ParamsObject` readers, then decide the 143 functions with evm_rpc referrers only.
