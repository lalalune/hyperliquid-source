# RE-004 #3913: the last relocation fields of the first-party fees windows

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. The method and its rules are in `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

357 registered first-party fees windows equalled #115 only outside their relocation fields. Where does each field go, is that
destination right for its type and for the source of the body, and can the window be filled?

## Result

| | |
| --- | ---: |
| windows taken, bytes | 354, 466,160 |
| windows left as they are: wrong or incomplete source | 3 |
| raw-equal bytes before and after | 435,163, 465,755 |
| raw-equal windows after | 323 |
| fields filled, of 8,360 | 8,240 |
| **predicted without reading the field, all confirmed** | **674** |
| **only read from #115** | **7,566** |
| left open: #115 has other content there than the source | 120 |

Most destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Every one was decoded from
its instruction and is valid for its type. No byte outside a relocation field changed. No prediction is refuted.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-import` | 48 | | body | 19 |
| `got-peer-symbol` | 40 | | constant | 634 |
| `got-window-symbol` | 323 | | constant of another release | 6 |
| `jump-table` | 68 | | instance | 2 |
| `plt` | 61 | | nothing else | 6,765 |
| `unique-constant` | 128 | | peer | 73 |
| `window-symbol` | 6 | | table | 67 |

| destination | fields |
| --- | ---: |
| .data | 137 |
| .data.rel.ro | 1,175 |
| .rodata | 1,227 |
| function | 3,625 |
| got function | 1,699 |
| got import | 93 |
| jump table | 132 |
| plt | 144 |
| thread-local | 8 |

## What the pointers reach

A field that rests on nothing but its type can hide a body compiled from another source. `rebuild.py --content` therefore reads what
#115 has at every filled text or Location pointer and looks for it in the source of the packet that compiled the body (`origins.json`, one line per
field in `content.json`; text lengths come from the instructions and are in `texts.json`). 1,793 read fields have such content:

| content | how the source accounts for it | fields |
| --- | --- | ---: |
| Location | Location of another build | 24 |
| Location | library | 643 |
| object | library or serde derive message | 169 |
| object | name in the packet's record | 30 |
| object | name in the source | 89 |
| object | text in the source | 23 |
| text | core formatter | 15 |
| text | in the source of a packet that it names | 15 |
| text | library or serde derive message | 40 |
| text | name in the packet's record | 7 |
| text | name in the source | 252 |
| text | part of a merged text | 83 |
| text | text in the source | 394 |
| visitor | name in the source | 9 |

- "object" is a constant that starts with a text, such as a serde `Expected` message or a field list. "visitor" is a vtable whose first
  method writes that text. "part of a merged text" means that rustc joined the text with its neighbours in a longer name or literal.
- "in the source of a packet that it names": the one-letter keys `s` and `c` in six windows of
  `RE-002-i3929-p12-trading-state-rematch`, which uses the harness of another packet. Its records name the compiled types ScaledAndRawVlm
  (`s`, `r`) and AddCrossScaledVlm (`a`, `c`), which have these keys.
- The library Locations were compared by hand with the line of the crate version that the harness locks, where the source is on this
  machine. rmp-serde, serde_core, chrono, rayon and hashbrown agree. So does indexmap: 0x44896f0 was compiled with 2.10.0 and gives
  `map.rs` 762:26. serde_json depends on the release: #115 has `ser.rs` 2022, 2032 and 664 and `read.rs` 570, the lines of 1.0.151 or
  later. 0x3c1ba40 was compiled with 1.0.154 and gives the three `ser.rs` lines; some older harnesses lock releases with other line
  numbers. Those fields are filled too. They rest on the same source text at another line number.
- "Location of another build" are the overflow Locations of the open-order caps and volume folds. `RE-004-node115-fees-data-objects/locations`
  builds the same functions with these Locations; the bodies stored here come from the source without them.

## Refuted predictions and wrong sources

The first run of the engine refuted 0x4704a00+172. The source was right and the engine was not: its witness for
`next_element_seed::<(User, FeeUserState)>` was one compiled instance (1,117 bytes) of a function that #115 also has from a crate with
another serde_json (1,104 bytes at 0x3f79910). The names differ only in the crate hash. The engine now keeps the other instances of a generic name
apart, and the window is filled.

Reading the texts showed what no prediction did. In 21 windows the body on main was compiled for another type or with placeholder
field names, and equals #115 outside the fields only because the code is the same. `RE-004-i3913-fees-right-instances` compiles 18 of them with
the types and names of #115; those bodies are the ones filled here. The other three are not filled (`skipped.json`):

| windows | reason |
| --- | --- |
| 0x2923ef0, 0x4227fe0, 0x5b07dc0 | Its body was compiled for another type: FeeRateMapSerde; #115 has NonceSetDe |

## Fields left open

In 33 windows #115 has content that the source of the body does not have. Those fields are not filled (`contradicted.json`), the others are.

| windows (open fields) | #115 has | source |
| --- | --- | --- |
| 0x1ea1a00 (3) | `type name SubBuilder` | RE-010-alt-trading-state-json-decoders |
| 0x22f06c0 (2), 0x276d1d0 (2), 0x5b012a0 (2), 0x5b015a0 (2) | `l1/src/qtys/impl_ntl.rs:682:1` | RE-004-node115-rolling-window-twins |
| 0x2a8ae60 (4), 0x2a8b0a0 (4), 0x56195a0 (5), 0x561dba0 (5) | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/raw_vlm.rs:17:21`, `l1/src/scaled_vlm.rs:16:21` | RE-004-node115-volume-folds |
| 0x2beafb0 (9), 0x54c2af0 (9), 0x54c4510 (9) | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/qtys/mod.rs:835:1`, `l1/src/scaled_vlm.rs:16:21` | RE-004-fees-update-triplets |
| 0x3674670 (4) | `l1/src/qtys/impl_ntl.rs:682:1` | RE-004-fees-rolling-pair |
| 0x3876290 (4) | `l1/src/qtys/impl_ntl.rs:16:1`, `l1/src/qtys/impl_ntl.rs:6:1`, `l1/src/qtys/mod.rs:847:1` | RE-004-node115-fees-solvency-leaf |
| 0x3c154d0 (1), 0x3c15810 (1) | `l1/src/qtys/impl_ntl.rs:682:1` | RE-004-node115-stake-delta |
| 0x3c15ba0 (3) | `l1/src/qtys/impl_ntl.rs:70:1`, `l1/src/qtys/mod.rs:833:1`, `l1/src/qtys/mod.rs:847:1` | RE-004-node115-fees-perp-quote-exact |
| 0x3c16680 (4) | `l1/src/qtys/impl_ntl.rs:70:1`, `l1/src/qtys/mod.rs:833:1`, `l1/src/qtys/mod.rs:847:1` | RE-004-node115-fees-spot-quote-exact |
| 0x3c17390 (1) | `l1/src/qtys/impl_ntl.rs:682:1` | RE-004-node115-referral-volume |
| 0x3c17590 (1) | `base/src/l1_map/entry.rs:64:17` | RE-004-node115-set-referrer |
| 0x3c17fc0 (1) | `l1/src/qtys/mod.rs:835:1` | RE-004-node115-reward-writer |
| 0x3c193d0 (3) | `base/src/l1_map/entry.rs:64:17`, `l1/src/qtys/impl_ntl.rs:682:1` | RE-004-node115-fees-register-referrer-exact |
| 0x3c1a250 (2) | `l1/src/qtys/mod.rs:835:1` | RE-004-node115-indexed-fee-credit |
| 0x3c1a3f0 (1) | `l1/src/qtys/impl_ntl.rs:682:1` | RE-004-node115-indexed-fee-credit |
| 0x3c1a510 (1) | `base/src/l1_map/entry.rs:64:17` | RE-004-node115-approve-builder-fee |
| 0x3c1ae50 (6) | `l1/src/qtys/impl_wei.rs:6:1`, `l1/src/qtys/mod.rs:835:1` | RE-004-node115-fees-distribution |
| 0x3c1ec40 (1) | `l1/src/qtys/impl_ntl.rs:682:1` | RE-004-node115-referral-total |
| 0x44896f0 (7) | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/qtys/mod.rs:847:1` | RE-004-node115-fees-volume-writer |
| 0x46a6860 (3) | `l1/src/fees/compute.rs:45:42` | RE-004-node115-owned-fee-scaling |
| 0x54c6f10 (6), 0x54c7b10 (6) | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/qtys/mod.rs:835:1` | RE-004-node115-fees-reassess |
| 0x5569580 (4), 0x5569c10 (4) | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/raw_vlm.rs:17:21`, `l1/src/scaled_vlm.rs:16:21` | RE-004-node115-schedule-request |

- The Locations are first-party files. The harnesses have the same operation in a file with another name or at another line, so the compiled pointer reaches
  another Location. A build with the file names and lines of #115, as in `RE-004-node115-fees-data-objects/locations`, closes them.
- 0x22f06c0 and 0x276d1d0 are raw-equal all the same: the bodies on main (`RE-001-node115-exact-copy-registration`) already had #115's
  value in the open fields. So 321 windows are closed by this packet and two are raw-equal over a Location their source does not have.
- 0x1ea1a00 decodes a record with the keys `b` and `s`. #115 calls the type SubBuilder; the source calls it BuilderShare. The two
  messages (+1594, +1698) and the visitor's vtable (+1889) follow from that name.

**Closed since:** `RE-004-i3913-fees-right-locations` compiles 31 of these 33 windows, 0x36ccc20 (see Limits) and three stake gates again with these Locations and field types, and
`RE-004-i3913-fees-right-locations-relocations-final` fills them. 0x1ea1a00 and 0x3674670 stay open. `contradicted.json` still names an older source for 0x3c1ae50,
`RE-004-fees-indexed-distribution`; the body came from `RE-004-node115-fees-distribution`.

## Two windows with callees bound by address

0x44896f0 (`RE-004-node115-fees-volume-writer`) and 0x3c1ba40 (`RE-004-node115-fees-day-rates-third`) were compiled against stand-ins for
some callees. Each such callee is a whole function of #115 with its own registered window, and that window names the same operation:

| field | callee | its own window |
| --- | --- | --- |
| 0x44896f0+1635 | 0x46a6860 | fees, scaling of a fill fee (`RE-001-i3913-fees-relocations-wave2`) |
| 0x44896f0+1935 | 0x4717ed0 | indexmap `Entry::or_default` (`RE-002-node115-indexmap-wave21-default-link`) |
| 0x44896f0+2050 | 0x3f18230 | `L1Map` `Entry::or_default` (`RE-001-node115-l1map-dispatch-references`) |
| 0x44896f0+2689 | 0x3f163b0 | `L1Map` `Entry::or_default` (same packet) |
| 0x44896f0+2834 and five more | 0x4524e40 | overflow report (`RE-001-node115-overflow-event-identity`) |
| 0x3c1ba40+332 | 0x46f3a10 | chrono 0.4.38 `<NaiveDate as Serialize>::serialize` (`RE-001-node115-foundation-p07-naivedate-collect-str`) |

`RE-004-node115-volume-maker-lane-115` interprets 0x44896f0 together with 0x3f18230 and 0x3f163b0 and gets the rows that the writer must leave,
which also ties the value types to these two copies. The window of 0x46f3a10 is labelled for the compact formatter and is called here with the
pretty one. The function writes one JSON string and no separator, so its code does not depend on the formatter. All these fields count as read.

## The names of 0x5b012a0 and 0x5b015a0

Main had these two names the other way round until 6090a6bd81. 0x5b012a0 reads the spot state, 0x5b015a0 a perpetual dex row. The bodies
were right, so no field was accepted or refused because of the names.

## Limits

- 0x36ccc20 formats a struct with stand-in field types (`Opaque8A` and others). Four of its fields (+68, +120, +157, +201) reach the `Debug`
  vtables of the real field types. They are filled, and which types those are is not established here.

- "nothing else" in the first table counts 6,765 fields with no name, constant, table or equal body recorded. The content check above supports some of them; it is
  a search for a word in the packet's files, not a comparison with a compiled object. The rest are calls and data addresses that rest on type alone.
- Most copies that reuse another window's body were compared by callee names only.
- This packet does not compare callee bodies, data objects or unwind records, and it changes no owner and no gate.
- `RE-004-node115-fees-binary-inventory` counts more fees functions than main registers under fees. Those rows are not in this packet.

## Reproduce

```sh
P=research/work-items/RE-004-i3913-fees-relocations-final
python3 $P/rebuild.py --check --self-test
python3 $P/rebuild.py --content
python3 research/work-items/RE-001-node115-relocation-engine/engine.py --audit fees
python3 -m unittest tests.test_fees_relocations_final_115
```
