# RE-012 #3911: the identity bar of transport, measured point by point

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- This packet changes the body of three registry rows and the label of 20, named below. It changes no owner and no gate.

## Question

Which points of the identity bar do the counted transport functions meet on main, and what is known only by reading #115?

The functions are those that [the list decided from the binary](../RE-012-i3911-transport-binary-inventory/README.md) counts: 248, 150,540 bytes.

## Result: points 2 and 5 are not met

[closure.py](closure.py) measures all points from #115, the registry, the unwind ledgers and the content audit. An independent review of the
version before refused points 5 and 7; the measurement is stricter now, and point 2 fails too.

| Point | Result | Measured |
| --- | --- | --- |
| 1. Extents | met | 248 of 248 have one registered window with the extent of their unwind entry; no overlap |
| 2. Raw-equal | **not met** | 248 of 248 registered bodies equal #115 in every byte, but 14 of them come from no ordinary build: 13 need an edited library source, one an added compiler pass |
| 3. Relocation operands | met | 4,537 recorded fields, each on an operand of #115 that can hold it. All 4,445 operands that leave their function have one. 117 thread-local immediates: 85 have a recorded field, for 32 a compiled body holds the load that the linker rewrites to these bytes |
| 4. Code destinations | met | 633 functions, all registered with their full extent, and 8 named imports |
| 5. Data destinations | **not met** | 476 addresses, 475 in a registered data window whose bytes equal #115. Open: 57 panic Locations that only a probe compiled, 478 operands without recorded compiled content, one data packet whose rebuild never ran, one pointer to an unmatched function |
| 6. Unwind | met | 248 of 248 frame records, CIEs, personalities and exception tables are called equal by a ledger; the digest is computed again from #115 |
| 7. Limits | met | the unusual builds are named in their rows; the rest is stated below |

[functions.tsv](functions.tsv), [destinations.tsv](destinations.tsv) and [locations.tsv](locations.tsv) have one row per function, destination and
panic Location. [measure.json](measure.json) lists every open object by address.

## Point 2: builds that are not ordinary

[builds.tsv](builds.tsv) names 20 functions, each with a quote from its packet. The same words are in `label` and `source_kind` of the row.

| Functions | What the build needs | Without it |
| --- | --- | --- |
| 0x2cee240 to 0x2ceeea0 (7) | **edited Tokio 1.53.1**, `sync/mpsc/block.rs`; `-import-instr-limit=500` | right length, 32 bytes differ |
| 0x2cef0b0 to 0x2cef6e0 (4) | **the same edit**; `-inline-threshold=800` | 484 bytes instead of 517 |
| 0x26a71c0 and its copy 0x5a2ff40 | **edited serde_core 1.0.229**: `#[inline(always)]` on `serialize_entry` | not recorded |
| 0x2ce1590 | **an added pass**: `-Cno-prepopulate-passes -Cpasses=function(sroa,memcpyopt),default<O3>` | right length, 34 bytes differ |
| 0x5a5ba50 | `-force-import-all -inline-threshold=225` | 128 bytes instead of 123 |
| 0x4785a10 | `-inline-threshold=205 -inlinehint-threshold=205` | 1,163 bytes instead of 1,021 |
| 0x47855c0 | `-disable-nounwind-inference` | right length, one address is computed earlier |
| 0x2ceda40, 0x2cedc50, 0x2cedf60 | `-inline-threshold=275` | Tokio's send is not inlined |

The first 14 are open: nobody shows that the node was built from such sources. The other 6 use unmodified sources with a flag and count as matched; a
build with plain rustc would be better evidence. No plain attempt was made for this packet, because the build queue waited for disk space.

## Point 5: what is open

- **Panic Locations.** 137 objects, 455 operands. 23 are emitted by a transport build at the right line and 28 by the packet of their window. For 29
  only a probe compiled them, but the unmodified library source (Tokio 1.53.1, serde_json 1.0.152, serde_core 1.0.229) has a call that can panic at that
  line and column. For **57 (195 operands) a probe is all there is**: it was given path, line and column read from #115. 53 of them, with 191 operands,
  are in `net_utils/src` and `base/src`; 4 are in the standard library, whose source is not on this machine. The harnesses of the transport functions
  compile the same code at other lines. To close this, the harness sources must have the file names and lines of the node.
- **Content of operands.** The [content audit](../RE-001-node115-operand-content-audit/README.md) has the compiled content for 812 of 1,290 data operands:
  584 equal, 206 with only another path or line in a Location, 22 different. For **464 it found none**, and 14 are in 0x2b698f0 and 0x480c6f0, which it
  does not list under transport.
- **Rebuild.** [transport-named-data](../RE-012-node115-transport-named-data/README.md) holds 17 data windows. `verify.py --rebuild` has not run since it landed.
- **0x64f01c0** points to 0x1568de0, a foundation function of 2,364 bytes that is not matched. 7 operands of transport reach this static.

The one data address without a window is 0x64c6ef8, the waker vtable of tokio's parker. It holds four pointers and no other byte, so the registry
cannot compare it. [Data wave 8](../RE-006-node115-transport-4of4-dec24-data-wave8/README.md) compares the entries with a compiled object.

## What "met" does not say

**970 of the 4,445 destinations were read from #115.** Reading is allowed by the owner's decision of 2026-12-17.

| Support | Operands |
| --- | ---: |
| placed without reading the window, by the raw-equal and read-fields waves of the RE-006 series or the two window placements | 2,416 |
| placed by the packet that matched the function, which says that it did not read them | 966 |
| predicted by [transport-relocations-final](../RE-012-i3911-transport-relocations-final/README.md) | 93 |
| read; the compiled name is that import | 16 |
| read; the same compiled name was placed at the same address elsewhere | 117 |
| read; the audit found the compiled content equal | 182 |
| read, an import | 31 |
| **read, nothing else than the operand's type supports it** | **624** |

Correction: the version before gave 290 read operands and left 1,646 unclassified. [placements.tsv](placements.tsv) now says for each packet behind the 1,646
whether it read its fields, with a quote. 0x5ab5be0, 0x2b7a290, 0x4781880 and 0x4784e90 were filled from #115 completely. Where a packet used bindings
of unclear origin, its fields count as read. The 966 rest on the word of their packets; they were not placed again here.

Another 8 read fields stay inside their function and are not in the table.

**A wrong source can hide behind a read field.** Four checks look for it:

- *Names.* 1,237 operands to functions have a recorded compiled name, 217 names in all. 205 names lead to one body each in #115. The other 12 are
  generic names without their type arguments, or stand-in message types; `NAMES_OF_SEVERAL` lists them. No other name leads to two different bodies.
- *Contents.* Of the 22 different operands of the audit, the wrong `savep` closure and the path template of 0x4784130 are replaced by
  [last-six-rows](../RE-012-i3911-transport-last-six-rows/README.md). The other 20 reach an object whose function has another body in the harness.
  [statics.tsv](statics.tsv) names the function of #115 behind each: 13 are matched by a packet of their own, **7 are 0x1568de0**.
- *Predictions.* 46 values of the read-fields waves were wrong. [predictions.tsv](predictions.tsv) has the reason for each, and none shows a wrong source: 18
  name another copy of the same code, 8 an equal constant, 12 another compiled form of the function (for example 209 and 173 bytes of
  `drop_in_place<io::Error>`), 5 miss the drop function that frees the fields of `Observer`, and 3 miss the error closure with the right text. For the
  item type of `Rx::pop` in 0x5ab6df0 only the size, 16 bytes, is known; the type in the source is a stand-in.
- *Reused bodies.* Three file reader closures, 0x26a4020, 0x26a40c0 and 0x26a4140, were registered with the body of another closure, for 0x26a40c0 one with
  another text. Raw-equal wave 1 had compiled each and placed all fields without reading them. The rows now use those bodies ([rows.json](rows.json)).
  0x2d4e520 still has the body of 0x476f710; a wave placed 6 of its fields without reading, one of them a callee in which the two differ.
  0x47614a0 has the body of 0x4810da0, and only the shape supports that.

**Function list.** 13 of the 248 are doubtful as transport and 62 are kept only because nothing contradicts their owner on main. Ten of the doubtful
ones, file reader and writer closures, are to go to foundation by a ruling of the session that works on it; that move has not landed.
Then 238 remain. All ten are raw-equal, so no open point disappears with them. 305 rows registered to transport with a library tag are not counted.

**Callees and data of others.** 189 of the 633 functions reached are equal only outside their own relocation fields. They belong to other
components or to library code. Data windows are checked for their bytes; where their pointers lead is up to their own packets.
[transport-named-data](../RE-012-node115-transport-named-data/README.md) reads 6 of its 17 pointers from #115, and its six lz4_flex Locations fit
releases 0.11.4 to 0.11.7.

**Sources.** Equal code does not show names. Many harness types are stand-ins with the layout of the original, and several panic Locations in the
compiled objects have the harness's own path and line. The frame poll harnesses use a stub of lz4_flex with its signatures only.

**Unwind.** The verdicts are those of the ledgers that `tools/unwind_registry.py` imports; nothing was compiled here. In some builds a neighbouring
function was added so that the padding of the last record agrees. Global order in `.eh_frame_hdr` and one link of the whole node are not covered.

**Fields without a type.** 351 of the 4,537 fields come from packets that kept the place, or the place and the symbol, but not the relocation type. Their
destination is checked, their type is not. 17 of these, in 0x58610b0, are recorded only for other functions with the same code.

## Reproduce

```sh
P=research/work-items/RE-012-i3911-transport-identity-closure
python3 -B $P/closure.py --check       # measures again; fails if a point got worse, names functions that joined or left the list
python3 -B $P/closure.py --self-test   # one defect per control, each must be reported at its point
python3 -B $P/sources.py --check --self-test   # the three tables behind the checks for wrong sources
python3 -m unittest tests.test_transport_identity_closure_115
```

It needs capstone and numpy, about 0.7 GB of memory and half a minute. [offline.log](offline.log) has the output, and that of the checks of the cited packets.
