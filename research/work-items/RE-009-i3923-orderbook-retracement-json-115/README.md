# Trailing-stop retracement JSON writers (Retracement::Pct / Px) on node 115

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Issue: 3923 (abci part list abci-p02); owner of the first-party code: `orderbook`
- Question: what are the three 912-byte functions 0x2cefcf0, 0x37be950 and 0x59dc980 (one shape), and their 944-byte callers?

## Observations

- Each 912-byte function is reached only by a tail jump from one 944-byte function (0x2d37650, 0x38cb230, 0x5a1ee60). Each 944-byte function is called from two struct writers, and those are called from the `UntriggeredOrder` writers 0x23fbba0, 0x23fb2c0, 0x5918650 and 0x5918c50 and from 0x4628bc0 / 0x4619400 (offline.log, callers.py). 0x5a1f310 is already registered as `TrailingStopOrder<M>::serialize`.
- The 944-byte function writes a one-entry pretty-JSON map. A u32 tag at offset 0 selects the arm, the payload word is at offset 8. Tag 1 writes key `Px` inline; tag 0 tail-jumps to the 912-byte function, which is serde_json `serialize_newtype_variant` with the variant name `Pct` folded in.
- A rebuild of `enum Retracement<M>` with variants `Pct(Decibps)` and `Px(Px<M>)` (derived `Serialize` with an empty serde bound, used for two markets) in a copy of the RE-006 order-book harness reproduces all six bodies: 0 differences outside relocation fields, 5,159 of 5,568 bytes raw-equal, and all 75 direct calls reach a callee that this build also reproduces. The variant name constant `Pct` is compared with the target bytes.
- The `Pct` instance stays out of line because both markets share `Decibps`; each `Px<M>` instance has one caller and is inlined. This explains why only one arm is outlined.
- Variants (variant.py): with `Freeze` payloads (`Decibps(u64)`, `Px<M>(NonZeroU64)`, the field types decoded by RE-001-node115-trailing-retracement-debug) the sizes stay 944 / 912 but no body matches. rustc then passes the payload by value. Node 115 passes the payload address and loads it after the key is written. (The variant output also lists the unrelated 912-byte `slab::Entry` instance of the harness, which matches none of these six either.)

## Inferences

- The 912-byte functions are the serde_json instance `serialize_newtype_variant::<Decibps>`. They carry the `dependency` tag `vendored-crates` and are not first-party credit. The 944-byte functions are the derived `Serialize` of a first-party enum, field `r` of the trailing-stop struct, and are registered under `orderbook`.
- The three copies of each shape are three crates that instantiate the same generic code.

## Not established

- The payload words in the source are `AtomicU64` stand-ins. The rebuild matches only with non-`Freeze` payloads (`Cell<u64>` payloads give the same six bodies, variant.py). We do not know why the node passes the payload by address while Debug decodes the words as `u64` / `NonZeroU64`. The source is not a claim about the field types of the node.
- `Retracement`, `Decibps`, `Spot` and `Perp` are names taken from the Debug packet. In this build the two market instances are byte-identical; the node has one 944-byte function per crate with two callers.
- The callers (0x2d38000, 0x2d38ca0, 0x38d0970, 0x38d1250, 0x5a1fda0) are not part of this packet.
- Operands are compared by destination. No linked image was built, and no acceptance gate changes.

## Reproduce

```sh
python3 research/work-items/RE-009-i3923-orderbook-retracement-json-115/verify.py --rebuild --self-test
python3 research/work-items/RE-009-i3923-orderbook-retracement-json-115/variant.py
python3 research/work-items/RE-009-i3923-orderbook-retracement-json-115/callers.py
python3 tools/run_tests.py --only test_orderbook_retracement_json_115.py
```
