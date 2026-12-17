# RE-010 #3919: grouped placement ID collection and link ownership

Component: exchange / trading orchestration. Target: Linux x86-64 hl-node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis checkout: `568d13c6e` (earlier commits unchanged). Independently authored
MIT static evidence; no captured execution or emulation, copied inferred source,
synthetic machine-code implementation, registry edit or gate change.

## Resolved question and overlap

The preceding `exchange-ownership-link-merge` packet identifies two additional
callers of the consumed linked-ID vector but leaves their input provenance open.
This packet closes the local collection-to-release data dependency in both:
**only successful secondary placement IDs enter the fresh vector; exactly two
collected IDs trigger peer linking, independently of whether the parent byte
allows the final parent/children handoff.** Failed secondary placements still
produce result rows and do not stop the loop. The vector either goes to the
consuming merge helper or is locally released, on these normal paths.

Latest-main searches before selection covered the four call sites, both caller
starts, and the hash-probe/book-selection helpers. Existing
`RE-010-node115-exchange-placement-results` covers ordinary/priority collectors,
not this inline grouped collection. `RE-006-book-peer-links-115` owns the peer
callee, `RE-006-node115-forward1-map-readback` the ID probe, and
`RE-007-node115-dex-registry-logic-byte-matches` the book selectors. Those helpers
are not reimplemented here. The exchange component catalogue and seed records
were consulted; addresses come from decoded FDEs and calls, not seed comments.
No inventory or literal analysis is changed/interpreted; `make reproduce` is
not applicable.

## Binary observations

All addresses are original ELF virtual addresses, mapped via ELF sections.
Two completely decoded FDEs each span 14,115 bytes:

| Copy | Half-open extent | FDE | Peer call | Consuming call |
| --- | --- | --- | --- | --- |
| A | `0x5561980..0x55650a3` | `0x13597ac` | `0x55631fe` | `0x5563242` |
| B | `0x55650b0..0x55687d3` | `0x1359800` | `0x556692e` | `0x5566972` |

The selected paths in B have address delta `0x3730`. Each is decoded and
asserted independently; no binary identity follows from that correspondence.
A calls placement `0x55f7090` and book selection `0x5aedf90`; B calls
`0x55f7e00` and `0x5aee050`. Both peer calls target `0x58e48e0`; both vector
handoffs target `0x58edb20`. This is selected call-site evidence, not an exhaustive
whole-binary indirect-xref census. The preceding packet provides the direct
consumer census.

Addresses below are A (add the stated delta for B). Stack offsets are relative
to the established frame, not inferred Rust field names.

* The parent placement result must have word `0x1a2` at stack+`0x1c0` to enter
  this path (`0x556301d`). Its payload is saved at stack+`0x370`; its ID at
  result+`0x40` becomes stack+`0x3a8`, and its byte at result+`0x59` becomes
  stack+`0x3c1`, subsequently copied to stack+`0x1a0`.
* After the parent result has been appended to the separate 112-byte reply
  vector, `0x556315d..0x556316f` initializes a new eight-byte-element vector
  at stack+`0x60`: capacity 0, pointer 8, length 0. No parent ID is inserted
  by this initialization. The branch at `0x556317e` either skips secondary
  processing (saved word equals 1) or enters the inline secondary loop.
* The secondary cursor starts at first-row pointer plus `0x48`
  (`0x5562394`), before entering this branch; its saved end is set at
  `0x5562daf`. The secondary cursor advances by `0x48`. Reaching the saved end pointer or
  seeing first qword 2 stops collection (`0x5563a98..0x5563aab`). This packet
  does not assign a high-level enum name to that sentinel or recover all earlier
  admission routes into this grouped branch.
* Secondary placement at `0x5563c9a` writes to stack+`0x1c0`. Exactly word
  `0x1a2` appends its qword at stack+`0x200` (result+`0x40`). The vector grows
  only when length equals capacity, then reloads its pointer before the store.
  Its length increases once per successful placement. No child-result byte or
  prior-ID membership test guards this append. Duplicates therefore survive
  collection. Error results bypass the ID append and still reach reply append
  and cursor advance. Successful secondary replies get byte `parent_byte XOR 3`
  at reply+8; this byte construction does not guard ID collection.
* After collection the book selector receives the first-row saved qword at
  stack+`0x168` and the context at stack+`0x18`. Its returned pointer becomes
  RBX for both relationship calls. This selector's established asset-to-book
  semantics remain owned by the existing RE-007 packet.
* Exactly length 2 calls the peer helper with that book, a fresh 20-byte identity
  copy, ID[0] in RDX and ID[1] in RCX. There is no equality/deduplication test.
  Lengths 0, 1 and greater than 2 skip this call. This test precedes the parent
  byte test, so a zero parent byte does not suppress peer linking.
* `0x5563203` tests the entire saved parent byte against zero (not bit zero).
  Any nonzero value passes saved parent ID as RDX and a copied
  `{capacity,pointer,length}` descriptor as RCX to `0x58edb20`. The normal
  continuation skips local vector release. Byte zero publishes the result
  vector and frees the collected ID allocation if its capacity is nonzero.
  The free receives the original pointer, capacity times 8 and EDX=0. Empty
  vectors skip free. Both paths then drop the saved parent payload.

Growth slot `0x64e5048` resolves by RELATIVE relocation to `0x43bbcd0`;
deallocation slot `0x64df4a0` resolves to `0x635de30`. The latter slot also frees
the separate 72-byte input-row allocation at `0x55631a1`; it is not the ID
vector. Allocator/deallocator roles are inherited from prior evidence. The
preceding merge packet establishes that `0x58edb20` consumes its input allocation
and iterates reciprocal updates even when destination lookup fails. This packet
does not show that an absent destination is reachable from valid grouped input.

## Inference, assumptions and remaining gaps

Under valid nonaliasing native layouts and normal helper returns, the vector
contains successful secondary IDs in encounter order, preserving duplicates.
The parent itself is not prepended. The peer decision depends on the count of
successful placements, not raw group length, and precedes the parent handoff
choice. These are induction/data-flow conclusions over the selected instructions,
not behavioral differential execution or a recovered source-level type.

Opaque placement, growth, selector, drop and relationship calls retain their
existing contracts; this packet neither reconstructs them nor guarantees return.
Unwind/LSDA edges, all earlier admission/routing, spot equivalents, alternate
codegen copies and malformed native layouts are excluded. Indirect branches
elsewhere in each caller are terminal in this selected-path checker. The full
function hash binds bytes but is not a full CFG or whole-function semantic proof.
No Rust implementation, two-build comparison, normalized/raw identity or whole
exchange denominator is measured. Next question: recover grouped routing and
its admitted sentinel/length combinations to establish when each relationship
path is reachable from valid requests.

## Offline replay and controls

From repository root:

```sh
python3 -B research/work-items/RE-010-i3919-exchange-ownership-group-links/replay.py
(cd research/work-items/RE-010-i3919-exchange-ownership-group-links && sha256sum -c MANIFEST.sha256)
```

Normal replay reads only, modifies no tracked files, and needs Python 3.12.3,
Capstone 5.0.7 and the existing ELF/FDE parsers. GNU objdump 2.42 was available;
no compiler/build is needed. `--write` explicitly regenerates observations.
`observations.json` retains full-FDE hashes/records, 1,502 selected raw bytes
and disassembly across both copies, relocation bindings, 24 bounded CFG paths,
and predicate boundary tables. Calls are opaque fallthroughs in those normal
paths. Boundary controls include success/error tags, capacity growth/spare,
end/sentinel exits, lengths 0/1/2/3/4, parent bytes 0/1/2/3/128/255, empty/allocated
release, and the consumed path avoiding local release.

All 190 explicit instruction anchors reject a changed final instruction byte
while artifact and saved-record checks are bypassed. This checks the anchors,
not arbitrary corruptions or runtime safety. No normalization masks are used.
An initial checker run failed `AssertionError: direct branches` because it
incorrectly required direct branches throughout these large callers. It was
corrected to terminate unrelated indirect edges; every retained selected path
still follows checked decoded edges. The final replay passes.

`make doctor verify` passed, logs in `work/worker19-doctor-verify.log`: hashes,
signatures, 39 imported files, 9,656 manifests and 70,568 entries verified.
Exact rebuild readiness remains false. Full suite/catalogue are coordinator
responsibilities and are not claimed here. Original focused output is in
`offline.log`; packet hashes are in `MANIFEST.sha256`.

Before committing, `git fetch origin main` updated origin/main to `432bf79d6`
(the remote reported a forced update; no local reset/rebase was performed).
The new `RE-010-node115-whole-exchange-proof` packet was read: it compares
reset-index vote wrappers and does not overlap grouped ID collection.
