# RE-012 #3911: the last relocation fields of the transport windows

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. The method and its rules are in `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

Of the registered first-party transport windows, 158 equalled #115 only outside 1,771 relocation fields. Where does each
field go, is that destination right for its type, and can the windows be filled?

## Result

| | |
| --- | ---: |
| windows, bytes | 158, 99,106 |
| raw-equal bytes before and after | 93,044, 99,004 |
| raw-equal windows after | 153 |
| fields filled, of 1,771 | 1,726 |
| **predicted without reading the field, all confirmed** | **93** |
| **only read from #115** | **1,633** |
| left open: prediction refuted | 4 |
| left open: other fields of those four windows | 40 |
| left open: value contradicted by another packet | 1 |

Most destinations are therefore read from #115 and not rebuilt, under the owner's decision of 2026-12-17. Every one was decoded
from its instruction and is valid for its type. No byte outside a relocation field changed.

| prediction rule | fields | | read fields also supported by | fields |
| --- | ---: | --- | --- | ---: |
| `got-peer-symbol` | 11 | | body | 27 |
| `got-window-symbol` | 73 | | constant | 33 |
| `jump-table` | 2 | | constant of another release | 1 |
| `plt` | 1 | | nothing else | 1,448 |
| `unique-constant` | 4 | | peer | 109 |
| `window-symbol` | 2 | | table | 15 |

| destination | fields |
| --- | ---: |
| .data | 53 |
| .data.rel.ro | 205 |
| .rodata | 164 |
| function | 627 |
| got function | 527 |
| got import | 35 |
| jump table | 17 |
| plt | 85 |
| thread-local | 13 |

## A second placement of the same windows

`RE-006-node115-transport-4of4-dec24-raw-equal-wave7` and `-wave8` placed 32 windows without reading them. `rebuild.py --blind`
puts their values into their compiled bodies: all 32 equal #115. This packet fills 29 of them. Of its fields there, 230 that the engine
only read, and 13 that it predicted, were also placed by those waves. Those waves list the weak points of their own rules. The counts in
the table above do not include this support.

`RE-006-i3911-transport-dec24-own-window-placement` placed most fields of nine windows and changed their registry rows. This packet
starts from those rows, so only the fields left open there are counted here. Its sister packet `-rate-window-placement` placed four more
windows without changing rows. In the two packets 27 fields to functions did not get #115's value. That is no sign of a wrong
destination: for 22 of them the function #115 reaches has the same masked body as another copy of the named function, and the other five
reach a registered window with that function's name.

One field is a real difference. The constructor 0x4784130 passes a caller Location at +528. #115 has `core/src/ops/function.rs` 250:5,
and none of the builds in the second packet has that. The field stays open (`contradicted.json`).

## The four refuted windows

0x4773ef0, 0x50df4c0, 0x1505980 and 0x17409d0 are 198-byte error closures. The first, third and fourth reuse the compiled body of
0x47739c0 (`RE-012-node115-ip-config-reader`), the second a body of `RE-012-node115-ip-config-file`. Both sources are the
JSON failure closure of a reader (0x47739c0 and 0x50dd610 in #115), with `<String as Display>::fmt` at +19 and the message
`serde_json::from_str: ` at +51. The four windows differ in both places:

- +19 reaches a 19-byte function (0x47735c0, 0x5616320, 0x15ebba0, 0x16c7ba0) that loads a pointer and a length from offsets 0 and 8, as
  `<&str as Display>::fmt` does. The ip-config-file packet saw the same choice in its builds: a borrowed path selects a 19-byte
  formatter, an owned path the 20-byte one.
- +51 reaches 0x44e417, the message ` savep `.

So the reused sources are the wrong instances. The windows equal #115 outside their fields only because the code is the same. None of
their 44 open fields is filled here and their registry rows do not change. The engine noticed only +19. The message has no recorded
constant, and before the rule for refuted windows was added it was read like any other field.

Wave 7 has the right body for 0x50df4c0: the second closure of `savep` in its build, with `<&T as Display>::fmt` at +19. The other three
have `lea rdi, [r14 + 8]` at +109 where that body has `mov rdi, [r14 + 8]`, so they need another build of the same closure.

Their direct callers are file writers: 0x4773b90 (transport) calls the first; seven state writers owned by abci, evm, foundation and
node-runtime, and one function without a window, the second; the foundation writers 0x1504330, 0x15047a0, 0x1504c10 and 0x15053f0 the
third; the foundation writer 0x1740650 the fourth. By callers only 0x4773ef0 is transport code. This packet does not change an owner.

## The 147 destinations that looked wrong

A first survey computed `field - addend + value` and found 122 destinations inside a registered window, 24 in no window and one in no
section, 147 in all. That formula gives the relocation's symbol, not the operand's address. `rebuild.py --addends` repeats it
for the rows selected here and finds 131; the other 16 are thread-local fields that the nine-window packet has placed since:

- 118 fields have a section symbol, so the addend holds the function's offset. Decoded, 106 of them reach a function start or a
  `.plt` stub and 12 belong to the refuted windows above.
- 29 fields, 13 of them still here, are thread-local offsets (`GOTTPOFF` relaxed to local-exec, and `TPOFF32`) and hold no address. All fall in the TLS block.

One real gap was hidden among them: `0x4784130+846` takes the address of 0x4783530, a three-byte function (`xor eax, eax; ret`)
without a registered window. The compiled source names it: an instance of `FnOnce::call_once`.

## Audit of all transport windows

`engine.py --audit transport` decodes every operand of all registered windows, with or without a relocation record (output in
offline.log). No operand reaches the inside of a function or an unmapped address. Open:

- functions without a window: 0x4783530 (3 bytes, from 0x4784130) and 0x4f152a0 (2,613, called by 0x4e47900);
- `.rodata`, `.data.rel.ro` and `.data` destinations without a data window; the log has the counts.

## Limits

- One pointed-to source location differs: serde_json `read.rs` line 597 in the build is 570 in #115, a known release difference. It is
  the field counted as `constant of another release`.
- A copy that reuses another window's compiled body takes that window's symbol names (`shared_names` in previous.json).
- "nothing else" means that no name, constant, table or equal body supports the destination beyond its type. The refuted windows show
  what that can hide: a source of another instance is found only if one of its fields has a recorded name or constant.
- This packet does not compare the callee bodies, the data or the unwind records, and it changes no gate.
- The survey's formula and the audit depend on the registry of 2026-12-25; `--check` does not.

## Reproduce

```sh
P=research/work-items/RE-012-i3911-transport-relocations-final
python3 $P/rebuild.py --check --self-test
python3 $P/rebuild.py --addends
python3 $P/rebuild.py --blind
python3 research/work-items/RE-001-node115-relocation-engine/engine.py --audit transport
python3 -m unittest tests.test_transport_relocations_final_115
```
