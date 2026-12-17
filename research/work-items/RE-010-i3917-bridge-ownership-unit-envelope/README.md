# RE-010 #3917: unit-event map envelope and error ownership

- Component: bridge; sole target Linux x86-64 hl-node #115.
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source checkout: `6aab7f255436ed5eedfd949d2d5e5d51f8df0f80`.
- Fetched reference: `a3b36188d87ce1d2586de20425b261b58850664f`.
- Status: static observations and explicitly bounded ABI inference. No gate,
  implementation, execution, whole-function identity or full request-layout claim.

## Question and overlap

The preceding `RE-010-i3917-bridge-ownership-msgpack-hosts` packet established
identifier success arms and nil comparisons, but left wrapper entry/error paths
and incoming ownership open. This increment resolves the three unit wrappers'
incoming single-entry-map paths, complete suffix classification, and identifier
failure-result forwarding. Those are additional findings, not renewed credit
for the prior success-tag mapping.

The initial fetch succeeded; the former fetch-pack obstacle is resolved.
Checked the fetched diff and bridge commit subjects, existing bridge identifier,
name-codec and JSON reader packets, and catalogue/seed references. No newer
bridge packet overlaps this question in that fetched snapshot. The prior packet
exists on this worker branch but is not yet present on fetched main; it remains
intact. Replay here is independent of that packet. Names of the six event
variants remain the prior name-codec result and are not needed by this checker.

## Evidence

Addresses are original ELF VAs, ends exclusive. The checker authenticates the
whole artifact, maps file-backed sections, reads actual FDE extents, completely
decodes each selected function with Capstone, and checks every direct branch
destination as an instruction boundary.

| Unit wrapper | End | Incoming owner | Call site |
|---|---|---|---|
| `0x2860910` | `0x2860c25` | `0x17b2160..0x17b2384` | `0x17b2236` |
| `0x443f030` | `0x443f345` | `0x2f3e1b0..0x2f3e40a` | `0x2f3e3db` |
| `0x5ae1a80` | `0x5ae1d95` | `0x478e610..0x478e834` | `0x478e6e6` |

The three 789-byte unit wrappers have no LSDA and each decodes to 221
instructions. The outer callers have 157, 163 and 157 instructions and retain
their LSDA addresses in `observations.json`. A whole executable-section
`call rel32` scan, filtered by FDE-entry instruction decoding, found exactly the
three incoming edges above, with zero rejected byte lookalikes. This does not
cover indirect calls or tail calls.

### Single-entry-map handoff

For all three outer owners, cached fixmap tag `0x80`, map16 `0xde`, and map32
`0xdf` reach the map-length paths. The inspected fixmap branch compares the
cached count with 1. Map16 and map32 use two- and four-byte big-endian counts,
respectively, advance the cursor, and compare the decoded count with 1.
Only equality reaches the unit-wrapper call; before that call, reader
`+0x20` becomes 1 (no cached marker). Non-one counts store output tag 4 at
`+0` and the count as a u32 at `+4`.

The checker validates the map16/map32 bounds branches and byte-swap operations,
not just the count comparison. Insufficient count bytes advance the pointer
by the remaining length, set remaining length to zero, and take a separate
fallback path. Its subsequent host/error-cleanup behavior remains unproved
here. Therefore this packet does not claim that every truncated envelope has a
particular final error. Fresh-marker normalization and all non-map entry paths
are also outside the asserted entry subset.

### Identifier failure and suffix result ABI

The unit wrapper saves output in `rbx`, reader in `r14`, passes a stack
result buffer and `edx=1` to its identifier host, then tests result tag 9.
A non-9 result copies bytes 0..31 from the stack result to the output and
returns, with no additional suffix consumption. The odd overlapping 32-bit
stores at output `+9` and `+12` preserve the same source byte at the overlap.
These are byte-layout observations; inactive/padding bytes need not be valid
high-level values.

Tag 9 uses the byte at result `+1` as a six-entry jump-table index.
The established host is assumed to return 0..5 on this tag; the wrapper adds
no range check. This is a type invariant assumption, not a claim about arbitrary
forged host results.

Every arm checks reader remaining length `+0x18` before reading. With at
least one byte, it consumes exactly one byte from reader pointer `+0x10`,
updates pointer/length, then classifies the byte. Nil (`0xc0`) writes
`9 | (variant << 8)` to output `+0`. Other bytes write tag 2 at `+0`,
a marker class at `+1`, and a byte payload at `+2`:

| Suffix byte m | Output +1 | Output +2 |
|---|---:|---:|
| 00..7f | 00 | m |
| 80..8f | 80 | m & 0f |
| 90..9f | 90 | m & 0f |
| a0..bf | a0 | m & 1f |
| c1..df | m | m & 1f |
| e0..ff | e0 | m |

This partition is inferred directly from fully asserted instruction sequences
and branch targets for all 18 arms. It is not a runtime test of 256 inputs.
The fifth-index arm has a different branch layout and is checked separately.

Empty suffixes do not read or advance the reader. They store tag 0 and the
same descriptor pointer used by the mismatch path. Writes to output bytes
`+1/+2` on this path use preexisting registers; **no defined EOF payload is
claimed**. Neither EOF nor mismatch zeroes the entire output.

Descriptor pointers are `0x644b120`, `0x648f540`, `0x64b0270`. Their
24-byte prefixes are equal (u64 words 0, 27, 37). This is a data-prefix
observation only; descriptor size, type, ownership/drop behavior and relocation
closure remain unresolved. Successful nil handling does not write this pointer.

### Comparison and controls

All three unit bodies agree after masking exactly three four-byte external
displacements per body: host call at `+0x18`, jump-table RIP displacement at
`+0x37`, descriptor RIP displacement at `+0x2c6`. Actual targets, tables,
body hashes, FDEs and direct CFG edges remain in `observations.json`.
This is sibling structure comparison, not Rust-to-target identity.

`selected.tsv` preserves original bytes for the asserted instructions of one
canonical unit wrapper and both distinct outer layouts. The other instances
are independently read and asserted on replay, not copied from this text.

18 negative controls modify only in-memory analysis views after authenticating
the input: tag/count/boundary immediates, cursor/result stores, endian conversion,
cache reset, EOF assignment, table target and descriptor data. Each is rejected
by the semantic/structural checks rather than the input SHA check; exact first
rejections are recorded. Six non-entry/end controls and one wrong-digest control
also pass. No target file is modified.

## Reproduce and results

From the assigned Linux checkout `/home/user/jobs/6`:

```sh
python3 research/work-items/RE-010-i3917-bridge-ownership-unit-envelope/check.py
(cd research/work-items/RE-010-i3917-bridge-ownership-unit-envelope && sha256sum -c MANIFEST.sha256)
make -j2 doctor verify
make -j2 reproduce
```

Python 3.12.3, Capstone 5.0.7, repository ELF/FDE readers; manual inspection used
GNU objdump 2.42 with Intel syntax and explicit start/stop VAs. No REA service,
captured execution, network other than the authorized fetch, or Rust build was
used. `--record` regenerates observations and selected bytes; default replay
compares both exactly. Original focused output is in `offline.log`; command
results and verbose-log hashes are in `verification.txt`. Full suite/catalogue
validation remains coordinator-owned.

Controller heredoc creation initially failed with `no space left on device`;
switching to the authorized single-quoted `./run` form succeeded. The remote
filesystem had 194 GB free. No target or checker failure was bypassed.

## Remaining gaps

No independent Rust implementation/comparison is claimed. Missing closure:
descriptor/helper bodies, exception semantics, all fresh-marker/non-map wrapper
paths, truncated-count fallback results, indirect/tail incoming references,
and full BridgeRequest payload-field ownership. Full bridge identity remains
unproved; no acceptance gate changes.

Next bounded question: bind the outer owners to their enclosing event record
fields and establish the truncated-map fallback/cleanup result ABI without
assuming that this unit-event enum is a full request payload.
