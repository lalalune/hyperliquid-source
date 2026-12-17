# RE-007-alt-visitor-description-witness: which type does each Serde `expecting` body describe?

- Components: `action-wire`, `risk`, `orderbook` (#3912, #3916, #3915). `action-dispatch` has no such window.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are unrebased ELF VAs.
- Claim status: the operands are predictions confirmed by whole-body comparison. Type names are observations
  of error strings. No Rust layout, decoder behavior or gate is claimed.

## Question

583 registered 25-byte `Visitor::expecting` windows in these components had one masked PC32 field, the address
of the description string. Three `fmt` bodies of the same shape bring the set to 586. Outside that field the code
fixes only the string's length. The registered names were tied to addresses through the masked operand itself:

- [debug wave 1](../RE-001-node115-first-party-debug-wave1-census/README.md) (365 windows) compiled one generic
  function per length and loaded each "authentic RIP-relative `.rodata` type/expecting string" from the target.
- the [byte census](../RE-001-node115-first-party-byte-census/README.md) (218 windows) compiled one function per
  name, and its `verify_expecting_rodata_target` decoded the target operand to check each address.

Placing the registered name would return the operand it came from. Can the name be found without reading it?

## Derivation

`rebuild.py` uses a different function and a different literal:

1. A relocated `.data.rel.ro` slot holds the `expecting` VA at +24 of a vtable with null drop, size 0, align 1.
2. FDEs that load this vtable are deserializers that report errors through the visitor.
3. The same FDEs load `&str` slots reading `"<name> with N elements"`, Serde's `invalid_length` message.
4. Only names with the length in our compiled body are kept. Exactly one must remain.
5. `<name>` must occur exactly once in `.rodata` outside the `" with "` messages. That VA is the prediction.

All predictions are complete before a body is compared. The unit test overwrites the 311 target operands with
`0x7fffffff` and obtains the same predictions, so the derivation does not depend on them.

## Results

| Component | Confirmed and linked | No witness | Literal repeated in `.rodata` |
| --- | ---: | ---: | ---: |
| `action-wire` | 223 | 70 | 4 |
| `risk` | 52 | 106 | 12 |
| `orderbook` | 36 | 51 | 32 |
| Total | 311 | 227 | 48 |

The 311 linked windows hold 7,775 bytes and now compare raw-equal without a mask (6,532 equal bytes before,
+1,243). No extent was added. Previous records are kept in `prior_candidate`.

The rule was also run, without registering anything, on every registered window of this shape in all components.
It made 715 predictions: 714 were confirmed and **1 was refuted**. At `0x4d9c060` (`exchange`) it predicts
`struct OutcomeTracker` and the target body holds something else. The refuted prediction is in
`comparison.json` under `refuted_predictions`.

## Controls

- 311/311 destinations shifted by +8 fail.
- 100,764/100,764 substitutions of another predicted description fail.
- A wrong length, or removing the vtable relocation, gives no prediction.
- Zeroing each placed field restores the archived compiler body hash.

## Limits

- 275 windows in scope keep their masks. For 227 no length-compatible `with N elements` message was found through
  the vtable; by registered label these include 83 structs, 45 enums, 43 tuple structs and 47 struct or tuple
  variants. The 48 repeated literals were not resolved by proximity.
- This binds a description to an address. It does not reconstruct the visitor's type or its fields.
- The circular-name concern applies to windows of this shape linked in other components by name lookup. This
  packet confirms some of them independently but does not change their records.
- Next: use the same witness FDEs to bind field-name tables to the types named here.

## Reproduce

```sh
P=research/work-items/RE-007-alt-visitor-description-witness
python3 $P/rebuild.py            # replay and compare with the committed files
python3 -m unittest -v tests/test_alt_visitor_description_witness_115.py
(cd $P && sha256sum -c MANIFEST.sha256)
```

[inputs.json](inputs.json) holds the registry entries used, frozen at `3caadc7b6`, so later registry changes do not
affect the replay. `rebuild.py --write` regenerates the packet and its registry entries and leaves entries that
another packet has since changed alone; run `make catalogue` after it. Observed
output is in [offline.log](offline.log) (Python 3.12.3, Linux x86-64). No captured code was executed.
