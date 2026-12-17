# RE-010 · Gossip priority bid validator (3 x 343 B)

Component action-dispatch (issue 3924). Linux x86-64 node 115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only.

## Observations

Three functions have identical bodies except for one call destination. Each has an exact `.eh_frame` FDE.

| FDE | Callers | Continuation call |
| --- | --- | --- |
| 0x285d2e0..0x285d437 | 0x2bdbcd9 (direct router 0x2bdbaa0), 0x2c16327 | 0x2c32660 |
| 0x5344330..0x5344487 | 0x55f9bd5 (timed router 0x55f99b0), 0x5549fe7 | 0x5575080 |
| 0x5344490..0x53445e7 | 0x55faca5 (timed router 0x55f99b0), 0x5534f17 | 0x5575380 |

In order, each function:

1. Rejects a slot index at +0x28 of `u64::MAX / 20` or more with error word 0x154 and the index as payload.
2. Rejects `Some(max_gas)` (tag +0, value +8) at or above that limit with 0x154, payload 1, and stored-zero bytes +0x12..+0x18.
3. Rejects IPv4 text (String at +0x10) of length 16 or more with 0x158, whose payload is the address of the String.
4. Otherwise runs core `Parser::read_ipv4_addr` (0x167ccb0, already registered as a core dependency window) and requires the whole input to be consumed, else error 0xbe.
5. Calls the continuation with (exchange, user, ip, index, max_gas).
6. Maps continuation success word 0x1a2 to outcome tag 14. Any other result becomes tag 15 plus the 112-byte error.

These are the same fields and errors as the arm-80 behaviour model in `src/action-dispatch/src/gossip_bid.rs`.

## Rebuild

[main.rs](main.rs) is one bin crate. `validate::<N>` is generic over three distinct `inline(never)` continuations `bid::<N>`.
It is linked by rustc 1.95.0 with opt-level 3, overflow checks, 16 CGUs, thin LTO, v0 mangling and `--emit-relocs`.
A real link is required: only at link time does core take part in thin LTO, so `Ipv4Addr::from_str` is inlined and
`read_ipv4_addr` is called directly, as in the node. An object-only build (`--emit=obj`) keeps an external GOT call to
`from_str` instead.

[verify.py](verify.py) checks that the linker relocations inside each rebuilt function are exactly the two call fields
(+0xb6, +0xe3). It resolves the rebuilt destinations to `read_ipv4_addr` and to the matching `bid::<N>` of that instance.
It decodes the node destinations (0x167ccb0 plus the per-instance continuation) and the six caller sites. Every other byte is compared.

Result ([offline.log](offline.log)): each instance is **335/343 raw-equal; 335/335 bytes outside the two call fields equal**.
In total that is 1,029 bytes in three newly registered windows, 1,005 raw-equal and 24 relocation bytes. The rebuilt call
displacements are the values the linker computed for the rebuilt symbols. No node displacement is written into a rebuilt body.

## Inferences and model choices

* The error and outcome layout follows RE-010-node115-fallible-handlers (`ActionError` repr(u16), `Other([u128; 6]) = 417`,
  so `Ok(())` is word 0x1a2, and the 15-tag `Success`). Variant 0x154 uses the RE-010-node115-evm-handlers stand-in: a six-byte
  field that the max-gas path stores as zero and the index path leaves uninitialised. The real error type is not recovered.
* The node compares `len < 16` (`cmp 0x10; jb`) and keeps the 0x158 block on the fall-through. `len > 15`, `len >= 16`,
  helper functions, `let`-`else`, `match` ranges and `if len < 16 {} else {..}` all miss: they produce either `cmp 0xf; jbe`
  (2 bytes differ) or a different block order. The spelling `a.ip.len().min(16) == 16` reproduces the bytes. It is a local
  choice, not a claim about the original source. The negative controls are in `verify.py --negative`.
* Names (`GossipBid`, `bid`, `validate`) are local. The continuations 0x2c32660, 0x5575080 and 0x5575380 are not compared here.

## Unknowns

The identity of the real error enum, the exact original spelling of the length check, and the bodies of the three continuations.

## Reproduce

```sh
python3 -B research/work-items/RE-010-node115-gossip-bid-validate/verify.py
python3 -B research/work-items/RE-010-node115-gossip-bid-validate/verify.py --negative
python3 -m pytest -q tests/test_action_dispatch_gossip_bid_validate_115.py
(cd research/work-items/RE-010-node115-gossip-bid-validate && sha256sum -c MANIFEST.sha256)
```
