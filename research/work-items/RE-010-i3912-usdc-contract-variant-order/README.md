# Node #115: variant order and payloads of `SetUsdcEvmContract`

- Target: node #115 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Issue: #3912, component `action-wire`
- Rows concerned: `0x2871710`, `0x4686df0`, `0x534f7a0` (5,114 bytes each), the three `visit_enum` readers of
  `VoteGlobalAction`. Their code is raw-equal and stays as it is; no registry row changes.

## Why

The three rows come from `research/work-items/RE-008-alt-global-votes/harness`. Its `SetUsdcEvmContract` named the
variants in the order `d b l L i o`. The reader passes only the address of the name table and its length, so the code is
the same in any order, and the comparison of code bytes did not show the error. The table itself does.

## Observations

1. Operand +1258 of each of the three readers is the address of a table of six names. In #115 it reads
   `l`, `L`, `i`, `d`, `b`, `o`, the same for all three.
2. The two JSON writers of the type, `0x28d9e90` and `0x53a52e0`, choose an arm by the stored tag. In tag order the
   labels and payloads are:

   | Tag | Label | Payload |
   | --- | --- | --- |
   | 0 | `l` | one field, `a` |
   | 1 | `L` | bool |
   | 2 | `i` | map (the arm without a tag value of its own) |
   | 3 | `d` | none |
   | 4 | `b` | none |
   | 5 | `o` | bool |

3. Readers and writers therefore give the same order independently.
4. `harness/l/src/votes.rs` of `RE-008-alt-global-votes` now has this order, each label with the payload it had
   before. A release build of the corrected harness (rustc 1.95.0, the packet's own profile and lock file) gives a
   function with the landed 5,114 bytes (SHA-256 `517867d0...`), and the name table behind its operand +1258 reads
   `l L i d b o`. `rebuilt.json` is the record of that build.
5. Builds of the corrected harness in its three profiles (`release`, `units8`, `units4`) give the bodies of 543, 500 and
   490 of the 593 windows in that packet's `census.json`, each with a clean operand check; together all 593. The
   correction changes no compiled code.

## Inferences

- The declared order of the enum in the node is `l L i d b o`. Derived readers and writers both number variants in
  source order.

## Unknowns

- `Link` is the only variant name that #115 shows (in the text of its struct reader). `Linked`, `Initial`, `Disable`,
  `Block` and `Open` are ours.
- Other packets keep copies of `votes.rs` with the old order; they use them for other types and their results do not depend
  on this enum's name table. They are listed by `check.py --copies` and are not changed here. Do not take the enum from them.
- `RE-001-node115-alt-vote-ordering/src/action.rs` already had the right order; it is not changed.

## Replay from the repository root

```sh
p=research/work-items/RE-010-i3912-usdc-contract-variant-order
python3 -B $p/check.py --check
python3 -B -m unittest -v tests/test_usdc_contract_variant_order_115.py
# rebuild: release profile of the corrected harness
export CARGO_TARGET_DIR=$PWD/work/target-usdc-order RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd research/work-items/RE-008-alt-global-votes/harness && cargo +1.95.0 build --profile release --offline --locked)
mkdir -p work/objs-usdc-order
cp $CARGO_TARGET_DIR/release/deps/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o work/objs-usdc-order/
python3 -B $p/check.py --rebuild work/objs-usdc-order
```

A host that is not Linux x86-64 must name the target and an ELF linker, as in
`research/work-items/RE-001-node115-operand-content-audit/builds/cross`.
