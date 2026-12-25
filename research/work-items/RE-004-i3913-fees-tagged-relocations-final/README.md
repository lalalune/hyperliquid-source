# RE-004 #3913: relocation fields of fees functions that main registers under another owner or a library tag

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. The method and its rules are in `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

`RE-004-node115-fees-binary-inventory` counts 104 functions as fees work that main registers under another owner or as library code, and that
equalled #115 only outside their relocation fields (action-wire/vendored-crates: 1; fees/vendored-crates: 23; foundation: 18; foundation/vendored-crates: 62). `windows.json` lists them.
Where does each field go, is that destination right for the source of the body, and can the window be filled? This packet changes
no owner and no tag. Whether these rows belong to fees is decided elsewhere.

## Result

| | |
| --- | ---: |
| windows taken, bytes | 104, 322,839 |
| raw-equal bytes before and after | 302,565, 322,678 |
| raw-equal windows after | 83 |
| fields filled, of 5,482 | 5,441 |
| **predicted without reading the field, all confirmed** | **384** |
| **only read from #115** | **5,057** |
| left open: #115 has other content there than the source | 41 |

Most destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Every one was decoded from
its instruction and is valid for its type. No byte outside a relocation field changed. No prediction is refuted.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-import` | 61 | | body | 52 |
| `got-peer-symbol` | 104 | | constant | 110 |
| `got-window-symbol` | 153 | | constant of another release | 6 |
| `jump-table` | 28 | | nothing else | 4,717 |
| `plt` | 27 | | peer | 8 |
| `unique-constant` | 11 | | table | 164 |

| destination | fields |
| --- | ---: |
| .data.rel.ro | 802 |
| .rodata | 683 |
| function | 2,629 |
| got function | 976 |
| got import | 80 |
| jump table | 192 |
| plt | 79 |

## What the pointers reach

A field that rests on nothing but its type can hide a body compiled from another source. `rebuild.py --content` therefore reads what
#115 has at every filled text or Location pointer and looks for it in the source of the packet that compiled the body (`origins.json`, one line per
field in `content.json`; text lengths come from the instructions and are in `texts.json`). 1,025 read fields have such content:

| content | how the source accounts for it | fields |
| --- | --- | ---: |
| Location | library | 389 |
| object | in the source of a packet that it names | 48 |
| object | library or serde derive message | 95 |
| object | name in the source | 76 |
| object | text in the source | 8 |
| text | in the source of a packet that it names | 121 |
| text | library or serde derive message | 12 |
| text | name in the packet's record | 26 |
| text | name in the source | 145 |
| text | not in the packet | 2 |
| text | text in the source | 44 |
| visitor | in the source of a packet that it names | 4 |
| visitor | library or serde derive message | 25 |
| visitor | name in the source | 29 |
| visitor | text in the source | 1 |

- "object" is a constant that starts with a text, such as a serde `Expected` message or a field list. "visitor" is a vtable whose first
  method writes that text. "part of a merged text" means that rustc joined the text with its neighbours in a longer name or literal.
- "in the source of a packet that it names": many censuses use the harness of another packet and have no source of their own.
- "not in the packet": the name StakeDiscount in 0x267b950 and 0x38a4d10. Their record names the compiled function for `typed_first::StakeDiscount` and
  `typed_second::StakeDiscount`, so the type is right.
- The library Locations are lines of rmp-serde, serde, serde_core, serde_json and hashbrown. #115 has serde_json `ser.rs` 664 and
  `read.rs` 570, the lines of 1.0.151 or later; a harness that locks another release has the same source text at another line.

## Fields left open

In 21 windows #115 has content that the source of the body does not have. Those fields are not filled (`contradicted.json`), the others are.

| windows (open fields) | #115 has | source |
| --- | --- | --- |
| 0x1803930 (2), 0x2f880f0 (2), 0x47dacb0 (2) | `struct MmFees with 2 elements` | RE-005-node115-wave20-serde-core-census |
| 0x180c300 (2), 0x2f910b0 (2), 0x47e3ab0 (2) | `struct StakeDiscount with 2 elements` | RE-005-node115-wave20-serde-core-census |
| 0x2041770 (2), 0x20b0e70 (2), 0x3995890 (2), 0x3a15da0 (2), 0x572a570 (2) | `struct SubBuilder`, `struct SubBuilder with 2 elements` | RE-002-node115-deps-wave-content |
| 0x22a71e0 (2) | `FeeTiers`, `vip` | RE-002-i3929-harness-same-extent-census |
| 0x22aa1d0 (2) | `StakeDiscountTiers`, `tiers` | RE-002-i3929-harness-same-extent-census |
| 0x267bab0 (2), 0x38aaac0 (2), 0x58cca80 (2) | `MmFees`, `maker_fraction_cutoff` | RE-002-node115-rmp-serde-json-monomorph-census |
| 0x2684070 (1), 0x38ac6b0 (1) | `SubBuilder` | RE-002-i3929-harness-same-extent-census |
| 0x268d6a0 (2), 0x38a8ea0 (2) | `VipFees`, `ntl_cutoff` | RE-002-i3929-harness-same-extent-census |
| 0x40b1dc0 (3) | `struct SubBuilder`, `struct SubBuilder with 2 elements` | RE-010-alt-trading-state-json-decoders |

These library functions were compiled for a stand-in type of the same shape. The code is the same, the type's name and its field list are
not. A build with the named type closes them. The rows of `RE-010-alt-trading-state-json-decoders` have the right fields `b` and `s`, but
the source calls the type BuilderShare.

## Limits

- "nothing else" in the first table counts 4,717 fields with no name, constant, table or equal body recorded. The content check above supports some of them; it is
  a search for a word in the packet's files, not a comparison with a compiled object. The rest are calls and data addresses that rest on type alone.
- The other type names were found in the packets, but a census of library functions does not always name the type of each body.
- Most copies that reuse another window's body were compared by callee names only.
- This packet does not compare callee bodies, data objects or unwind records, and it changes no owner and no gate.

## Reproduce

```sh
P=research/work-items/RE-004-i3913-fees-tagged-relocations-final
python3 $P/rebuild.py --check --self-test
python3 $P/rebuild.py --content
python3 research/work-items/RE-001-node115-relocation-engine/engine.py --audit fees
python3 -m unittest tests.test_fees_tagged_relocations_final_115
```
