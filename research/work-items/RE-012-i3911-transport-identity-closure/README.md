# RE-012 #3911: the identity bar of transport, measured point by point

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- This packet matches no function and changes no window, owner or gate. Whether the gate can be set is for an independent review.

## Question

Which points of the identity bar do the counted transport functions meet on main, and what is known only by reading #115?

The functions are those that [the list decided from the binary](../RE-012-i3911-transport-binary-inventory/README.md) counts: 248, 150,540 bytes.

## Result

[closure.py](closure.py) measures all points from #115, the registry and the unwind ledgers.

| Point | Result | Measured |
| --- | --- | --- |
| 1. Extents | met | 248 of 248 have one registered window with the extent of their unwind entry; no overlap |
| 2. Raw-equal | met | 248 of 248 registered bodies equal #115 in every byte |
| 3. Relocation operands | met | 4,537 recorded fields, each on an operand of #115 that can hold it. All 4,445 operands that leave their function have a recorded relocation; every destination is a function start, a GOT slot with its relocation, a named import or data |
| 4. Code destinations | met | 633 functions, all registered with their full extent, and 8 named imports |
| 5. Data destinations | met, one exception | 476 addresses, 475 in a registered data window whose bytes equal #115: 259 in `.rodata`, 190 in `.data.rel.ro`, 26 in `.data`, plus one in zero-filled `.bss`. The exception is below |
| 6. Unwind | met | 248 of 248 frame records, CIEs, personalities and exception tables are called equal by a ledger; the digest is computed again from #115 |
| 7. Limits | stated | below |

The one data address without a window is 0x64c6ef8, the waker vtable of tokio's parker. It holds four pointers and no other byte, so the registry
cannot compare it. [Data wave 8](../RE-006-node115-transport-4of4-dec24-data-wave8/README.md) compares the entries with a compiled object.

[functions.tsv](functions.tsv) and [destinations.tsv](destinations.tsv) have one row per function and per destination.

## What "met" does not say

**Most destinations were not predicted.** How the 4,445 destinations were obtained:

| Support | Operands |
| --- | ---: |
| placed without reading the window, by the raw-equal waves of the RE-006 series or the two window placements | 1,911 |
| predicted by [transport-relocations-final](../RE-012-i3911-transport-relocations-final/README.md) | 93 |
| read from #115, and supported by an equal body, constant, table or peer | 82 |
| **read from #115, nothing else than the operand's type supports it** | **713** |
| placed by the packet that matched the function; not classified here | 1,646 |

Reading is allowed by the owner's decision of 2026-12-17. The waves use rules such as "nearest copy", some of them chosen with the values
known; their packets say where. Some of the packets behind the 1,646 say
that they did not read the window. This was not checked again. Three fields of 0x4784130 among them are read (wave 10).

**A wrong source can hide behind a read field.** Two checks look for it:

- *Names.* 1,237 operands to functions have a recorded compiled name, 217 names in all. 205 names lead to one body each in #115. The other 12 are
  generic names without their type arguments, or stand-in message types; `NAMES_OF_SEVERAL` lists them. No other name leads to two different bodies.
- *Contents.* An audit of what compiled operands point to (`RE-001-node115-operand-content-audit`) was not on main when this was
  written. Its draft had 1,276 data operands in 176 transport windows: 584 equal, 206 with only another path or line in a panic Location, 22 different, 464 without
  recorded content. Of the 22, one was the wrong `savep` closure and one the path template of 0x4784130; rows with the right source replaced both
  in [last-six-rows](../RE-012-i3911-transport-last-six-rows/README.md). The other 20 reach an object of the right shape whose *function* has another body in the harness: the initializers
  of `LazyLock` statics (0x64f01c0, 0x64f0190, 0x64fdc60, 0x64fdc70, 0x64fdcb0) and one action closure of the lock profiles (0x64965c8).

**Function list.** 13 of the 248 are doubtful as transport and 62 are kept only because nothing contradicts their owner on main. Ten of the doubtful
ones, file reader and writer closures, are to go to foundation by a ruling of the session that works on it; that move has not landed.
Then 238 remain. All ten are raw-equal, so no open point disappears with them. 305 rows registered to transport with a library tag are not counted.

**Callees and data of others.** 189 of the 633 functions reached are equal only outside their own relocation fields. They belong to other
components or to library code. Data windows are checked for their bytes; where their pointers lead is up to their own packets.
[transport-named-data](../RE-012-node115-transport-named-data/README.md) reads 6 of its 17 pointers from #115, and its six lz4_flex Locations fit
releases 0.11.4 to 0.11.7. Its full rebuild
has not been confirmed since it landed: the build waits for disk space on this machine.

**Sources.** Equal code does not show names. Many harness types are stand-ins with the layout of the original, and several panic Locations in the
compiled objects have the harness's own path and line.

**Unwind.** The verdicts are those of the ledgers that `tools/unwind_registry.py` imports; nothing was compiled here. In some builds a neighbouring
function was added so that the padding of the last record agrees. Global order in `.eh_frame_hdr` and one link of the whole node are not covered.

**Fields without a type.** 351 of the 4,537 fields come from packets that kept the place, or the place and the symbol, but not the relocation type. Their
destination is checked, their type is not. 17 of these, in 0x58610b0, are recorded only for other functions with the same code.

## Reproduce

```sh
P=research/work-items/RE-012-i3911-transport-identity-closure
python3 -B $P/closure.py --check       # measures again; fails if a point got worse, names functions that joined or left the list
python3 -B $P/closure.py --self-test   # one defect per control, each must be reported at its point
python3 -m unittest tests.test_transport_identity_closure_115
```

It needs capstone and numpy, about 0.7 GB of memory and half a minute. [offline.log](offline.log) has the output, and that of the checks of the cited packets.
