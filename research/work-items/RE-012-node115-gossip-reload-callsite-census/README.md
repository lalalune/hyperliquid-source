# RE-012: node #115 gossip reload canonical call-slot census

- Component: `node-runtime`; bounded follow-up to [#3927](https://github.com/lalalune/hyperliquid-source/issues/3927).
- Question: do the two previously traced calls exhaust the `0x64e7318` indirect-call slot that resolves to connection/reload entry `0x5a628d0`?
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Method: exact `.text` byte census for direct `E8 rel32` calls to `0x5a628d0` and RIP-relative `FF 15 disp32` calls through slot `0x64e7318`; authenticate the hits against indexed FDEs and the ELF relocation.

## Finding

The full `.text` census found exactly two `FF 15` call instructions resolving to `0x64e7318`: `0x2acd967` and `0x2ad1880`. Both sites are in the two enclosing FDEs already traced in [the caller-path packet](../RE-012-node115-gossip-reload-callers/README.md). There are no `E8 rel32` call instructions in `.text` whose destination is `0x5a628d0`. The sole `.rela.dyn` entry with addend `0x5a628d0` is the `R_X86_64_RELATIVE` relocation at `0x64e7318`.

This closes the census for those two static call encodings and the canonical relocation slot. It does not prove there are no calls formed through a copied function pointer, vtable, computed target, or another dispatch mechanism. It does not establish runtime reachability or exhaust callers of the broader gossip reload behavior.

The existing caller-path packet supplies the branch conditions at both call sites. This packet adds only the target-wide reference census and its reproducible negative result; it does not repeat or widen those branch claims.

## Reproduce

```sh
PYTHONPATH=tools python3 -B research/work-items/RE-012-node115-gossip-reload-callsite-census/verify.py
python3 -B -m unittest tests.test_node115_gossip_reload_callsite_census -v
(cd research/work-items/RE-012-node115-gossip-reload-callsite-census && shasum -a 256 -c MANIFEST.sha256)
```

The verifier authenticates the target, the three indexed FDE bodies containing the two callers and destination, both call instruction boundaries and exact bytes, and the slot relocation. The whole `.text` census is bounded to the two stated instruction encodings; it never executes or emulates the captured binary.

## Evidence

Static evidence only. No node process, filesystem, network, or external service was used. No component acceptance gate advances.
