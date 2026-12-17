# RE-010 #3917: truncated map-count error and cleanup ownership

- Component: bridge, sole target Linux x86-64 hl-node #115.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source: `e8ab144511544309e7054060991b4f7546b5103e`; fetched main: `432bf79d6`.
- Status: new static path/ABI evidence, no implementation or identity claim.
- Authored scope: this new packet only; earlier commits remain unchanged.

## Question and overlap

The preceding `RE-010-i3917-bridge-ownership-unit-envelope` packet left the
truncated map16/map32 fallback and cleanup result unresolved. This packet closes
that path through the three outer decoders, identifier hosts, and cleanup
helpers. The earlier success variants and nil suffix checks receive no new credit.

Checked latest main's tree and bridge README address references. The earlier
MessagePack host packet is already upstream. No other bridge packet supplies
this truncated-count chain. Catalogue/seed leads and the prior host census were
consulted before selecting it. `RE-002-node115-json-rmp-result-drops-link`
already identifies the I/O cleanup helper family and leaves those helpers
outside its comparison; `RE-002-node115-rmp-result-niches` identifies the
by-reference cleanup ABI. Those are attribution inputs, not new helper identity
claims. This packet independently checks the bridge-specific arguments and
paths from the authenticated target.

## Evidence

All addresses are original ELF VAs; ends are exclusive. Actual `.eh_frame`
records delimit nine completely linearly decoded functions. Direct branch
edges are checked against instruction boundaries. Complete CFG edge lists,
call operands, body hashes, FDE/LSDA addresses and selected original instruction
bytes are retained in `observations.json` and `selected.tsv`.

| Outer decoder range | Identifier host | Cleanup helper | Temporary argument | Returned error pointer |
|---|---|---|---|---|
| `0x17b2160..0x17b2384` | `0x1a8b7e0` | `0x189e140` | `0x644b120` | `0x641ccb0` |
| `0x2f3e1b0..0x2f3e40a` | `0x3204ab0` | `0x3025e80` | stack word containing `0x648f540` | `0x64622f0` |
| `0x478e610..0x478e834` | `0x4af2d60` | `0x48722a0` | `0x64b0270` | `0x6497718` |

Each identifier host is 1,769 bytes; the cleanup helpers are 206, 209 and 206
bytes. Full decoding establishes the selected instruction boundaries, not full
path coverage or semantic closure for those functions.

### Truncation result, including cursor and cache

Precondition: a valid reader with cached marker `0xde` (map16) or `0xdf`
(map32), and respectively fewer than two or four count bytes remaining.
Pointers describe a valid slice; forged reader memory is outside scope.

1. The outer decoder consumes all remaining count bytes by adding the remaining
   length to the cursor and sets remaining length to zero. It sets a cleanup
   flag and calls its identifier host with `edx=1`. The middle copy also creates
   a temporary tag-1 object carrying the static pointer on its stack.
2. The cached map marker is still present. The host loads it, resets reader
   `+0x20` to 1, and dispatches via its actual signed-relative table entry.
   Both map16 and map32 entries recheck count-byte availability. Zero remaining
   bytes takes the host's short-count branch at relative `+0x2f0`.
3. That branch adds zero to the cursor, leaves remaining length zero, stores
   output tag **1** and the per-copy error pointer at output `+8`, then returns.
   It does not call the map visitor, read payload bytes, or decrement recursion
   state on this path.
4. The outer decoder's non-9 result arm forwards all 32 result bytes, including
   the tag and pointer. It then takes the flagged cleanup path and returns.
   The copied padding/inactive bytes have no asserted high-level value.

Thus the returned error is the identifier host's tag-1 result, not the
outer decoder's temporary descriptor. This is different from the known
no-marker EOF tag 0 and non-one map count tag 4. The default replay lists all
18 short-count logical cases: map16 lengths 0/1 and map32 lengths 0/1/2/3,
for three copies. These are consequences of statically checked branches, **not
18 target executions**. Exact-width counts leave this short-count subset; their
final decode behavior is outside this increment.

### Why cleanup preserves the forwarded result

The first and third helper receive the pointer value directly; the middle
helper first loads it from the passed stack address. Each masks its low two
bits. Tags 2/3 return through an unsigned range check; tag 0 falls through a
zero test to the same epilogue. Only tag 1 enters the owning branch.

All three bridge temporary pointers have low tag 0. Their cleanup therefore
returns without reading descriptor contents, invoking a destructor, or calling
an allocator. The middle helper reads the pointer from the stack, not the
pointed-to descriptor. This closes the cleanup dependency **for these actual
bridge arguments**; the heap-owning tag-1 branch remains outside the semantic
claim. Merely observing equal descriptor prefixes would not establish this.

The outer LSDA call-site tables independently bind the host call to cleanup
landing pads `0x17b2362`, `0x2f3e3ea`, `0x478e812`, each with action 0.
The pads test the saved flag, invoke the same cleanup helper with the same
argument, then pass the saved exception to `0x63f0a50` (`_Unwind_Resume@plt`).
This proves static exception-edge ownership. The established truncated path
itself has no throwing call inside the host. Personality behavior, type/action
chains for other paths and unwinder execution remain untested.

## Replay and controls

From repository root, with Python 3.12.3 and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-010-i3917-bridge-ownership-truncated-map/replay.py
(cd research/work-items/RE-010-i3917-bridge-ownership-truncated-map && sha256sum -c MANIFEST.sha256)
```

Default replay is deterministic, offline, read-only and independent of the two
prior worker packets. It imports only repository ELF/FDE readers. `--record`
explicitly regenerates evidence; it is not needed for replay. Manual inspection
used GNU objdump 2.42, Intel syntax and bounded VA ranges. No captured code was
executed or emulated. No Rust implementation/comparison was attempted; no
normalization masks, synthetic code bytes or equivalence denominator apply.

Results: nine complete linear decodes; three error/cleanup chains; 326 exact
instruction assertions; 14 in-memory corruption controls; nine non-entry
controls, two logical length-boundary controls, and one wrong-digest control.
Mutations cover count threshold, cursor length, cleanup flag, success test,
result stores, helper argument load/tag mask, cache reset, host error tag and
pointer store, cleanup target, and LSDA landing-pad ownership. They are applied
after artifact authentication, so rejection tests the proof rather than just
its digest guard. First rejection messages are retained in the observations.
The unmodified image is the positive control.

An initial LSDA mutation changed an unasserted protected-range length and was
accepted by the semantic checks. The run failed with `accepted mutation
0x1a11f8`; it was not counted as passing. The corrected control changes the
host-call landing-pad field at `0x1a11f9` and is rejected for cleanup ownership.
The overlap grep returned exit 1 for no matching truncated-map README; that is
an original negative search result, not a failed build. The authorized fetch
reported an upstream forced update; no local reset/rebase/merge or forced
command was performed.

`make -j2 doctor verify`, `make -j2 reproduce`, focused replay and manifest
results are recorded in `verification.txt`/`offline.log`; verbose build logs
remain under ignored `work/`. Full suite and catalogue validation are owned by
the coordinator. No shared registry, gate or generated file is changed.

## Remaining gaps

This establishes the valid cached-map short-count path and its actual cleanup
argument dependency. Fresh-marker normalization, all non-map inputs, complete
heap-owning cleanup behavior, descriptor semantic names/content, enclosing
event-record field ownership and full BridgeRequest payload layout remain
unresolved here. No complete Rust helper identity or bridge identity is claimed.
Next question: bind the three outer decoders to their enclosing event-record
fields through incoming call sites and field stores.
