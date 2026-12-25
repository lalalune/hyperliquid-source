# RE-011 #3917: the last relocation fields of the bridge windows

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. The method and its rules are in `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

Of the 370 registered first-party bridge windows, 235 equalled #115 only outside 5,350 relocation fields. Where does each field
go, is that destination valid for its type, and can the window be filled?

## Result

| | |
| --- | ---: |
| windows, bytes | 235, 346,332 |
| raw-equal windows after | 232 |
| fields filled, of 5,350 | 5,296 |
| **predicted without reading the field, all confirmed** | **241** |
| **only read from #115** | **5,055** |
| of these, supported by nothing but their type | **4,524** |
| left open: three windows built from the wrong source instance | 54 |

Nearly all destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Each was decoded
from its instruction and is valid for its type. No byte outside a relocation field changed. A filled window says that the
instructions are the compiled ones; it does not say that the callee or the data was rebuilt.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-import` | 11 | | body | 11 |
| `got-peer-symbol` | 21 | | constant | 378 |
| `got-window-symbol` | 89 | | constant of another release | 8 |
| `jump-table` | 48 | | peer | 102 |
| `plt` | 20 | | table | 32 |
| `unique-constant` | 51 | | nothing else | 4,524 |
| `window-symbol` | 1 | | | |

Destinations: function 2,801, got function 799, .rodata 731, .data.rel.ro 703, plt 114, jump table 80, got import 37, .data 31.

## Three windows with the wrong source instance

The engine refuted nothing here. That is weak evidence for a copied row, because a copy often has no recorded name or constant that
could disagree. `rebuild.py --copies` therefore compares the 46 selected rows that reuse the compiled body of another
window with that window:

| copied rows | |
| --- | ---: |
| same texts, and callees with the same body outside their own operands | 16 |
| same texts, at least one callee with another body | 27 |
| another text | 3 |

The three are 0x2771420, 0x36cbdb0 and 0x593f610 (707 bytes each). They reuse 0x44d3d10, the JSON writer of the deposit vote
`{user, usd}` in `RE-011-i3917-bridge-withdrawal-json`. #115 loads the key `wei` at +222 and calls, at +238, a map entry writer of
252 bytes (0x2597070, 0x46505b0, 0x507d0f0) where the deposit vote calls one of 258 bytes (0x4648c20). The only callers, 0x256a950,
0x45f4900 and 0x500f350, step over 32-byte elements: these are the `CWithdrawal {user, wei}` rows of `queue` in the pending
withdrawals of staking (`RE-001-node115-foundation-json-withdrawal-queue`), not bridge rows. Only the bytes outside the fields are
the same. Their 54 fields stay open (`contradicted.json`) and their registry rows do not change: they need a compiled body with the
right source.

## A Location that is filled but not rebuilt

0x2c3edb0 and its copy 0x559e320 (withdraw3) load a panic Location at +902: `l1/src/qtys/impl_ntl.rs` 6:1 in #115. The harness of
`RE-001-i3925-vaults-withdraw3` has its own path there, and its callees are stand-ins. The two windows are raw-equal, but this field
was read from #115 and the compiled object behind it differs. No other window has such a stated difference in its evidence
(`RE-011-i3917-bridge-shared-rows-relocations-final`, which also compares the texts with the sources).

The 27 rows with another callee body are open to the same doubt in a weaker form. The callees are drop glue, sequence writers and
panic helpers of generic code, so the caller is the same generic function, probably for another element or writer type. The compiled body
does not prove which type. Their fields are filled, because the instructions are equal and the destinations are valid.

## Audit of all bridge windows

`engine.py --audit bridge` decodes every operand of all 370 windows (output in offline.log). 6,533 fields leave their window. None
reaches the inside of a function or an unmapped address. One destination is a function without a window: 0x1546aa0 (2,058 bytes),
which cuts long keys short, called from three fields.

## Limits

- "Nothing else" means that no name, constant, table or equal body supports the destination beyond its type. The three windows above show
  what that can hide.
- `--copies` sees only rows whose id marks them as copies. Strings have no terminator; where the code gives no length, three letters
  are compared. It reads today's registry; `--check` does not.
- Eight Locations or messages agree with the ones of another library release only.
- Owners and dependency tags are not changed. The list of bridge functions, `RE-011-i3917-bridge-binary-inventory`, counts some
  functions that main registers under another owner; they are not in this packet.
- Callee bodies, data objects and unwind records are not compared here, and no gate is changed.

## Reproduce

```sh
P=research/work-items/RE-011-i3917-bridge-relocations-final
python3 $P/rebuild.py --check
python3 $P/rebuild.py --self-test
python3 $P/rebuild.py --copies
python3 research/work-items/RE-001-node115-relocation-engine/engine.py --audit bridge
python3 -m unittest tests.test_bridge_relocations_final_115
```
