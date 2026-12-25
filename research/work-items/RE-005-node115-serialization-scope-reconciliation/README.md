# RE-005: the 209 mapped and the 192 counted serialization functions of node #115

- Component: `serialization` (audit issue #3929). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing is executed.
- Question: `research/progress.json` records `total_function_windows` 192 for serialization, from the
  [codec closure](../RE-005-node115-serialization-codec-closure/README.md). The
  [mapped inventory](../RE-005-node115-serialization-mapped-inventory/README.md) behind the `mapped` gate counts
  209 serialization FDEs. Which functions differ, and why?
- Claim status: observation over the two committed inventories. No gate or count changes. One owner fix
  (below).

## Result

[reconcile.py](reconcile.py) gives every function that either inventory counts as serialization one row in
[reconcile.tsv](reconcile.tsv). Output in [offline.log](offline.log).

| Functions | Bytes | Reason |
| ---: | ---: | --- |
| 142 | 63,992 | in both |
| 50 | 37,437 | closure only: reached by a coder-argument edge; the mapped inventory, built from fork `Location` references and the registry, does not have these FDEs |
| 14 | 4,532 | mapped only: library code, `rust-core` (the `core` `Debug` bodies of the fork unit and its `io::Error` drop) |
| 27 | 16,793 | mapped only: library code, `vendored-crates` (registered with that dependency tag: `BTreeMap`, `BTreeSet`, `VecDeque`, `Vec` encoders and varint helpers of the fork) |
| 26 | 1,219 | mapped only: not fork codecs (no coder-argument edge); the closure's owner corrections moved them out |
| **259** | | **209 mapped, 192 closure** |

The 26 are the windows of the closure's owner corrections: 8 `<&str as Debug>` copies and the `&T`
forwarder `0x46dd810` (`rust-core`), 4 alloy-primitives visitors (`vendored-crates`), 6
`TransactionSignedWire`/`TransactionWire` visitors (evm), 6 rmp-serde newtype forwarders (consensus,
bridge, l1-shared, orderbook), and `0x298f160`, an RLP flag-pair function registered to foundation.

So the 209 is not a larger serialization scope: 67 of its rows are library code or other components' code,
and it lacks 50 codecs that the closure finds through argument flow. Inference: 192 is the better
denominator. Not covered, as the closure README says: codecs fully inlined into non-codec callers, and
codecs with no edge to another codec and no fork `Location`.

## Registry check and owner fix

`reconcile.py` also lists the node115 windows registered as first-party `serialization` that are not one of
the 192. On main before this commit there was one: `node115-fp-i3907-serialization-tcp-greeting-2cd8270`
(`0x2cd8270..0x2cd8368`, registered after the closure was built). Its only caller is `0x232ba08` in
`0x232b9b0`, the `encode_sized_value::<&TcpGreeting>` window registered to transport, and `TcpGreeting`
is defined in `src/net-utils`, a transport path in `research/components.json`. It is that type's writer
inlined below a transport caller, the case the closure README lists as not searched. Its component is now
`transport`; body, source and evidence are unchanged. After the fix the check prints 0.

## Reproduce

`python3 -B research/work-items/RE-005-node115-serialization-scope-reconciliation/reconcile.py` (seconds;
`--no-registry` skips the registry check).
