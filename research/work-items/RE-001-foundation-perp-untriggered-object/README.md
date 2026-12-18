# RE-001 #3906 · Untriggered orders in MessagePack and JSON objects

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 30be77056b. Can the perpetual book's object visitors be
distinguished from the spot visitors even when their instructions agree
outside relocations?

## Evidence

All addresses are ELF VAs. Each selected extent spans one .text FDE
and has the same size as a complete compiled STT_FUNC.

| Object visitor | Dispatcher / site | Raw equal | Equal outside fields | LSDA |
|---|---|---:|---:|---:|
| 0x27b3360..0x27b37a6 | 0x18ed510 / 0x18ed645 | 1017/1094 | 1014/1014 | 36 |
| 0x27a1370..0x27a16db | 0x2d59440 / 0x2d59675 | 801/875 | 799/799 | 52 |

The [market path checks](../RE-001-node115-spot-orders-27f5810/compare.py)
trace PerpDex and spot_books to separate dispatchers. The replay follows
each dispatcher to its object arm. At 0x27b3434 the MessagePack arm
loads Oid. At 0x27b3464 and 0x27b346b it loads UntriggeredOrder and
the two-element variant table. Relative links at 0x642ef40 and 0x642ef50
resolve to one-byte names s and t. The checker resolves the corresponding
object symbols across codegen units and checks both lengths and bytes.

| Binding | Perpetual | Spot |
|---|---|---|
| MessagePack enum | 0x17ba230 | 0x17b7a90 |
| JSON enum | 0x23fc1a0 | 0x23fc6e0 |
| Growth slot | 0x64e67c0 | 0x64e6890 |
| Row builder | 0x2d9de90 | 0x2d9e0c0 |

The [earlier arrays](../RE-001-node115-untriggered-map-27ffea0/)
at 0x27ffea0 and 0x27d4000 reach the same perpetual enum decoders via
0x19f7790 and 0x1dd1840. The object calls are at 0x27b3472 and
0x27a149d. Both markets use 224-byte rows and share cleanup at
0x27838c0 and 0x2778ed0. Both growth slots resolve to 0x43bc130.
Thus testing the resolved function alone loses a distinguishing operand.

## Implementation and comparison

The [existing Rust model](../RE-001-node115-untriggered-map-27ffea0/src/lib.rs)
uses SmallMap of Oid and UntriggeredOrder with the order-specific PerpMarket
layout. The previous [JSON probe](../RE-001-foundation-report-json/)
measured 868 bytes. The locked order harness gives 875 with six codegen
units and 862 with eight. MessagePack gives 1094 and 1088 respectively.
The market attribution follows callers and operands. Layout alone cannot
identify the nominal types or original compiler partition.

Two clean six-unit builds agree on the map_rows objects. Two visitors
qualify, zero match raw, zero unmatched in this selection. The [log](offline.log)
and [record](census.json) give full differences and 39 four-byte PC32,
PLT32 and GOTPCREL operands with addend -4. The replay checks their
destinations, memcpy GLOB_DAT, unwind PLT and slot, CFI instructions
and 88 LSDA bytes. Only 0x27ac270 and 0x27b8c60 also pass the respective
layout masks. Both fail the binding check at exactly three operands.
Each separate spot substitution, all 15,752 bit flips, shifts, truncations
and extensions fail. No credit for spot, arrays or helpers.

## OrderCore control

The [earlier JSON access probe](../RE-001-node115-vendored-p05-json-access/)
reported a two-byte excess at 0x1eb2650. The same six-unit order build
used here emits a full 7590-byte OrderCore reader. The verifier follows
both calls from 0x23fc1a0 at 0x23fc33f and 0x23fc44c into TriggerOrder
and TrailingStopOrder. All four calls at 0x1f08117, 0x1f081eb, 0x1ec7d86
and 0x1ec8052 reach 0x1eb2650..0x1eb43f6. Its object symbol names PerpMarket.
7068/7590 bytes agree raw and 7030/7030 outside 140 four-byte fields.
The [log](offline.log) records both hashes, differences, operands, CFI,
220 LSDA bytes and ten jump-table destinations.

The spot path via 0x23fc6e0 reaches 0x1f268b0..0x1f28656. It fits
the same mask. The only changes are the jump table, two calls to the
optional size reader, price, a sequence reader and an Expected vtable.
Both jump tables resolve to the same relative code offsets. Both vtables
resolve their formatter at +24 to 0x25eb740. At +0x774 and +0xa06 the
perpetual reader calls 0x22aba40 and the spot reader calls 0x22a6f60.
All six individual substitutions fail the replay's binding control.
The replay checks target bindings and data. Independent placement and
transitive helper identity remain open. Neither OrderCore is registered
here. The residual ledger assigns the readers to vendored dependencies.

## Reproduce

From repository root, Linux x86-64 with rustc 1.95.0, Python 3.12.3,
pyelftools 0.33 and binutils. Use fresh directories. ThinLTO, level 3,
overflow checks, offline locked Cargo builds. No probe or capture execution.

```sh
set -eu
d=research/work-items/RE-001-foundation-perp-untriggered-object
bash "$d/build.sh" work/order29a 6 8
bash "$d/build.sh" work/order29b 6
python3 -B "$d/census.py" work/order29a/o6 work/order29b/o6 work/order29a/o8 >work/order-replay29.log
cmp work/order-replay29.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
for r in 27b3360:27b37a6 27a1370:27a16db; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

Use --write to regenerate census.json and bodies.bin. On the base use
`python3 -B "$d/register.py"` and `make catalogue`.

## Limits

The builder measures 389 vs 557 bytes. Enum readers measure 638 vs 656
and 1038 vs 1073. The JSON key, peek_error and custom error measure
175 vs 184, 207 vs 102 and 110 vs 123. The panic location at 0x64229e8
has a different path and read.rs line 597 vs 570, column 9. Both drop
bodies agree outside their own fields. Dynamic resolution, transitive
calls, vtables, personality and whole-component identity remain open.
No gate change. Next isolate the branch accounting for the 18-byte
difference in the MessagePack enum reader.
