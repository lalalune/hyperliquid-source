# RE-005 #3912: delayed-envelope broadcaster child ownership

- Component: action-wire; Linux x86-64 hl-node #115.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source checkout: `07ef3a97991735c4bbd27adddf6960fc8780b873`.
- Fetched reference: `a3b36188d` (origin/main); prior packet remains intact.
- Static observations and bounded type inference only. No captured execution,
  emulation, signing, production input or full-identity claim. No gate changes.

## Resolved question and overlap

The prior `action-wire-ownership-delayed-envelope` packet identified the
`broadcaster` child call but left its internals open. This packet resolves the
child's outer JSON representation, selector-to-payload ownership, result ABI,
and closing-token/error branches. It does not revisit the action JSON dispatcher.
The older `RE-005-node115-delayed-action-wire` packet established **writer**
selectors and payload widths; it expressly left node input errors open.

The current byte registry has an **unmatched** same-extent dependency candidate
for `0x298e150` in `RE-002-i3929-harness-same-extent-wave2` (alloy primitives).
That is supporting context, not new ownership credit or an identity match here.
No registered windows were found for the three structural readers below.
The seed catalogue contains no inferred address seeds. The component catalogue
allocates action-wire but supplies no proof of these reader boundaries.
The fetched-main diff was inspected before authoring and before commit; no newer
packet in that diff recovers these readers. No synchronization operation changed
this checkout or the prior commit.

## Observations

All coordinates are original ELF VAs. The checker derives file offsets through
ELF sections and validates FDE extents using `.eh_frame` plus `.eh_frame_hdr`.

| Role | Complete FDE, exclusive end | Relevant edge |
|---|---|---|
| Broadcaster value reader | `0x22ec630..0x22ec9a7` | envelope map `0x1f5b2ff` and sequence `0x1f5ba5f` |
| Object variant-name and colon reader | `0x1def2b0..0x1def477` | `0x22ec719` |
| Bare-string variant-name reader | `0x1e22c50..0x1e22dab` | `0x22ec6ac` |
| Evm payload reader, partial semantic analysis | `0x298e150..0x298e7fe` | `0x22ec76b` |

The first three functions total 1,689 bytes. Their complete direct-branch CFG
edges and all call sites are recorded, with relocation-backed call-slot targets.
A full `.text` E8 prefilter followed by decoding from owning FDE starts yields
exactly the four incoming edges in the table for these three readers. This does
not enumerate indirect callers. Parent FDE `0x1f5ab90..0x1f5c340` is pinned as
context, not newly recovered code.

1. **Variant recognition.** Both name readers compare length 3 and `Evm` at
   `0x5eac0a`, or length 11 and `Broadcaster` at `0x5eac0d`. The two-entry
   relocation-backed expected-variant table is `0x642d130`. They return byte
   selector 0 or 1 at result +0, with the parser pointer at +8; errors return
   selector 2 and an error at +8. The object reader additionally requires and
   consumes `:` (`0x1def405..0x1def416`). Unknown names reach `0x2cf1360` and
   `0x2cf8390`; spelling, case and length are not inferred from adjacency.
2. **Payload ownership.** The outer reader calls the object-name reader after
   `{`. At `0x22ec728..0x22ec72f`, selector 0 reaches `0x298e150`, selector 1
   reaches `0x1e3e180`, and selector 2 propagates error. The latter receives a
   20-byte destination (`0x22ec797..0x22ec7c8`). The former's string branch
   passes width 32 to the helper in slot `0x64e1e48` at `0x298e382..0x298e388`.
   Full payload acceptance rules, including hex syntax and array behavior,
   remain outside this packet.
3. **Bare names do not supply payloads.** The `"` arm reads a variant name,
   propagates selector-2 errors, and otherwise constructs an error via slot
   `0x64e0900` (relocated to `0x5c54bd0`); its expectation descriptor at
   `0x6422a70` points to `newtype variant`. It then reaches the outer error
   return at `0x22ec759`. Neither recognized bare name reaches a payload
   success return. Other non-object/non-string leading tokens take the error
   branch `0x22ec93a`.
4. **Exactly one object entry.** After a successful payload helper, the outer
   reader scans whitespace using mask `0x100002600` (tab, LF, CR, space), then
   requires `}` at `0x22ec900`; failure takes `0x22ec954`. A comma, a second key,
   and EOF cannot pass this closing gate. This is conditional on successful
   payload consumption; this packet does not claim complete input acceptance.
5. **Result tag is not variant tag.** Outer result +0 is success 0 / error 1.
   On success, +1 is selector 0/1 and +2 starts payload storage. The Evm path
   copies 32 payload bytes; the Broadcaster path copies 20 meaningful bytes.
   The success return copies a 33-byte selector/payload region to result +1
   (`0x22ec90f..0x22ec927`); padding beyond the shorter payload is unspecified.
   On error +8 holds the error. The envelope checks result +0 against 1,
   then copies result +1 to its seen/variant local at stack +0x1e0 and stores
   payload separately (`0x1f5b304..0x1f5b358`). This connects input selector
   ownership to the writer's native selector at +0x125 and data at +0x126.
6. **Missing broadcaster is not an implicit Evm value.** The envelope initializes
   the seen/variant local to 2 at `0x1f5ac80`, rejects a repeated key at
   `0x1f5aed2`, reloads it into r12d at `0x1f5b8aa`, and at `0x1f5bc2d` only
   branches to completed-record assembly when it differs from 2. Otherwise it
   formats the missing 11-byte field name and takes the envelope error return.
   Thus the child error tag 1, child variant 1, and parent unseen tag 2 are
   distinct layers, despite their overlapping numeric values.

## Replay and controls

Run from `/home/user/jobs/3` on the authorized Linux checkout:

```sh
python3 -B research/work-items/RE-005-i3912-action-wire-ownership-broadcaster-child/check.py
python3 -O -B research/work-items/RE-005-i3912-action-wire-ownership-broadcaster-child/check.py
(cd research/work-items/RE-005-i3912-action-wire-ownership-broadcaster-child && sha256sum -c MANIFEST.sha256)
```

`observations.json` retains compact selected original bytes/disassembly, five
whole-FDE hashes, complete CFG edges for the three structural readers, resolved
call sites, variant table pointers and validated direct xrefs. No normalization
or byte masks are used. `--write` explicitly regenerates observations.
The checker uses repository ELF/FDE parsers and Capstone; common ELF helper code
is reused from the MIT prior packet, with no dependency on that packet at replay.
No inferred source is copied into a reconstruction.

Controls independently mutate the variant spelling, table length, closing-branch
polarity, selector store and payload-call displacement, and a variant relocation.
They bypass the global digest check and must fail semantic checks. Five FDE
start/interior/exclusive-end controls enforce half-open ownership. These are
static evidence controls, not differential wire-input tests. An initial control
exposed that operand-only checking failed to reject a changed branch mnemonic;
the checker now also checks polarity. That failed development run is retained
in `validation.txt`. Normal and optimized Python runs both pass.

## Limits and next question

This resolves structural child ownership and ABI, not complete helper semantics.
String escaping, parser recursion internals, exact error formatting, payload
validation, allocation/unwinding, all indirect caller closure, MessagePack reader
ownership and the second delayed-envelope instantiation remain open. No Rust
implementation, source-to-target byte comparison or whole-node identity is
claimed. The 1,689-byte structural extent is an evidence scope, not reconstructed
byte coverage. The next useful question is the MessagePack reader's corresponding
selector/payload ownership and whether it enforces the same single-entry shape.

Exact offline checks and tool versions are in `validation.txt`; verbose doctor,
verify and reproduce logs remain under ignored `work/worker15-followup/`.
Coordinator final suite/catalogue integration is not claimed here.
