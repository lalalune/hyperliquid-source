# RE-005 #3912 · UserSetAbstraction MessagePack writers

Component action-wire. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bfb9346c6e. Can the slot 77 borrowed writer, including the adjacent
chain and abstraction selectors, be reproduced by a compiled typed payload?
Addresses are ELF VAs. Static, offline, no target or probe execution.

## Observations

The [dispatcher inventory](../RE-005-i3912-action-rmp-fields/operands.tsv)
gives operand +830 in 0x2bce570 and 0x2bcbbf0. Both dispatch blocks advance
the payload by eight and supply Action, UserSetAbstraction, type and
userSetAbstraction. The [census](census.json) preserves the blocks, literal
addresses and FDE data. The borrowed call at 0x2bce8ad selects the entire
.text FDE [0x240dc20, 0x240deb8), record 0xd09ea0.

* The delegate is at +64. Its byte +11 selects 0x25e7670 or 0x25e7940
  with length six. The tag key and all five field keys are conditional.
  String writes to 0x25e8750 test result 2. The call at 0x240dd08 takes
  the payload base to 0x285f320 for signatureChainId.
* After hyperliquidChain, 0x240dd3c reads byte +61. The four signed
  entries at 0x5ec840 select function offsets 305, 389, 371, 380.
  Their literals in selector order are Local, Sandbox, Testnet, Mainnet.
* The user field reads 20 bytes at +40 with a 42-byte text buffer.
  The indirect call at 0x240de0d uses the GOT slot 0x64e4d08, resolved
  by RELATIVE to 0x2eabb50. This is a fixed formatter call. No vtable
  operand was found.
* At 0x240de24 the four-byte load at +60 includes the chain and
  two trailing bytes. The call at 0x240de3a enters 0x2458130, whose
  low-byte selector and five-entry table at 0x5ed11c give e/i/z/u/p.
  The nonce at +32 goes to 0x25e9c70. See the earlier
  [selector tests](../RE-005-node115-delayed-action-wire/user-abstraction-selector/README.md)
  for length and invalid-input behavior of the adapter.

## Implementation and comparison

The [Rust probe](driver.rs) adapts MIT types from
`src/node115-alt-trading-action-serialize/src/{bytes,types,hex}.rs`.
StateA provides a second key for the abstraction field. Other is a
harness arm. The Chain newtype, transparent address and nonce wrapper
are layout inferences. The original private type names and crate graph
remain open. The [build](build.sh) uses the RE-010 locked graph, serde
1.0.229, rmp 0.8.14 and rmp-serde 1.3.0. In temporary copies it inlines
both struct starts, takes the tagged serializer function pointer through
black_box and inlines the raw hex serializer. The borrowed profile
outlines U256 and inlines the integer hex serializer. All writes remain
active. Rust 1.95.0, opt-level 3, overflow checks, 16 units and ThinLTO.

Two clean builds agree on the [object bodies](bodies.bin) and all records.
For the one new candidate 581/664 bytes agree raw and 568/568 outside
13 PLT32, ten PC32 and one GOTPCREL operand, each four bytes with addend
-4. No raw-equal body. The [checker](census.py) follows the wrapper call
and all operands in both linked images, checks literal prefixes within
pooled data, compares table destinations, validates CIE and FDE programs
excluding CIE distance and initial PC, and requires absent LSDA. Replaying
the verified displacements on a scratch copy recovers every target byte.
Single-bit mutation at every byte either breaks the fixed comparison or
changes the checked destination. One-byte truncations and extensions
fail. Removing the Chain wrapper gives 666 bytes with an early selector
load. The control body is retained intact.

The same compilation reproduces three prior helper FDEs outside relocations
at 0x2458130, 0x25e7670 and 0x25e7940. No new credit for these.
[Offline results](offline.log) retain the different lengths for U256,
to_hex_raw, write_str and write_uint. Matching lengths alone on the
reserve, grow and marker helpers give no equivalence claim.

## Reproduce from repository root

```sh
p=research/work-items/RE-005-user-abstraction-240dc20
bash "$p/build.sh" work/ua91a
bash "$p/build.sh" work/ua91b
python3 -B "$p/census.py" --builds work/ua91a work/ua91b | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_register_census_delta
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

For registration run `python3 -B "$p/register.py"` and `make catalogue`
before checking overlaps and catalogue consistency. The script uses
register_census_delta and shard_registry with only fp-action-wire rows.

## Limits

The owned dispatcher call at 0x2bcbf2d targets [0x240dec0, 0x240e2c2).
The owned derive profile produces 912 bytes versus 1026, calling
write_str for user where the target inlines the four-byte key. No
registration for this mismatch. Next resolve the owned key write and
check the remaining callee bodies. No runtime, full component denominator,
whole-ELF identity or gate change claimed.
