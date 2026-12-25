# RE-012 #3921 · InfoRequest field writers and IndexMap ownership

Linux x86-64 #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base main `bf0aa906413e5f939677e90712503e713629347f`. MIT independent model.
Scope is this directory only. No gate or registerable new compiler window.

## Question and issue assessment

What consumes the values built by the three still mismatched field writers
below 0x273bf30, and which object does each writer destroy after insertion?

The supplied lalalune #3921 acceptance issue remains valid. The local
Info API row shows 561 windows and 260,322 bytes, 3/4 gates. The
Ungrounded /info arm of src/hl-node/src/http_server.rs still returns
HTTP_STATUS_INTERNAL_ERROR for unsupported state. The checklist lead
for 0x273bf30 is stale. RE-001-node115-info-request-owned registered
node115-info-request-owned-273bf30 as request to Value with 9,864/9,864
non-relocation bytes equal. It reported builds of 548/603/419 against
559/631/429 for the writers. No live issue metadata was queried.

RE-005-info-request-value-115 already established the logical field
types, optional address format and unique append. RE-001 corrected the
three optional Boolean guards. RE-002-node115-indexmap-string-insert-link
and RE-002-node115-json-map-insert-aliases-link placed the adapter and
core independently. The new result joins all three writers to the
specific adapter, core return layout and drop code. It checks every
byte lane of the returned payload into each cleanup site and distinguishes
a missing prior value from a prior JSON null. Replacement is a synthetic
ABI control. No duplicate key is claimed reachable in these requests.

## Observations

The replay decodes complete indexed extents with Capstone, checks
branch and call operands on selected paths and propagates byte labels
across straight-line moves. See offline.log for bounds and the 20 direct
sites. At 0x2e3fb58 the handler calls 0x273bf30. On paths reaching the
writers, RDI is the stack map, RSI/EDX the field name slice and RCX
the field address. Offsets in the log are local adjustments from R14.
The two intermediate writes test RAX immediately. Other sites jump to
0x273e73d or 0x273e7ff. Nonzero goes to 0x273e746 which stores the
error and calls 0x2780510. The special map branch (overflow on zero
minus the first word) reaches slot 0x64e0b08, serde_json Error::syntax
0x5c54800, with code 10 and zero coordinates for these short names.

| Writer | Sites | Input | insert_full | Drop previous |
|---|---:|---|---|---|
| 0x26eb830 | 13 | String ptr +8, len +16 | 0x26eb971 | 0x26eb9c8 |
| 0x26ebe80 | 2 | optional 20 bytes after presence byte | 0x26ec04f | 0x26ec0a6 |
| 0x26ec100 | 5 | Boolean byte | 0x26ec1ea | 0x26ec241 |

For S = 1 << 63, observed tags are S for null, S+1 for Boolean,
S+3 for String. The Some branch uses slot 0x64e4d08 to impl-serde
0x2eabb50 with 42 output bytes, 20 input bytes and trimming disabled.
The None arm joins the same insertion. The Boolean cases here start at
writer entry, so false does not imply that a caller's omission guard passed.

Each call uses RDI = RSP+32 for the result, RSI = map, RDX = RSP+8
for the key, RCX = RSP+192 (String and optional address) or RSP+184
(Boolean). Adapter 0x2b6cb40 moves the 24-byte key and 72-byte value to
RCX and R8 pointees for 0x26f3fc0 at 0x2b6cd05. The compared catalogue
records are node115-w4-thinlto-vendored-crates-2b6cb40 and
node115-rust-vendor-w5-vendored-crates-26f3fc0.

* Append stages key, value and hash at +0x78, +0x90, +0xd8 and stores
  a 104-byte entry. It increments length and returns index then S+5.
* Equal length and zero bcmp at 0x26f40f9 lead via 0x26f4118 to the
  bounds check at 0x26f419f. Entry bytes 24..95 move to result bytes
  8..79 before replacement. Index goes at +0. The resident key stays.
  The incoming key with nonzero capacity goes to 0x64df4a0
  (0x635de30, _rjem_sdallocx) at 0x26f422f.
* All three writers move RSP+0x28..0x6f inclusive to RSP+0x70..0xb7.
  Only S+5 skips 0x26ae950 (node115-dcopy-26ae950). The scalar
  cleanup returns immediately for null and Boolean. String capacity at
  +8 gates a tail call through the same deallocation slot with pointer
  at +16 and zero flags. Writers return zero on these success paths.

## Evidence

- Change types: non-ui
- Test results: Linux x86_64, Python 3.12.3, Capstone 5.0.7, pyelftools
  0.32, GNU objdump 2.42, rustc +1.95.0 (59807616e 2026-04-14).
  `make doctor` passed. `make verify` verified the binary and imports then
  failed on the preexisting tools/elf_index.py packet digest. No repair.
  Full checks and catalogue integration remain centralized.
- Proof of change: run from repository root with work/index/node-115-fde.tsv
  present. The replay invokes rustc +1.95.0 --edition=2024 -O on model.rs
  with output in a temporary directory under work/. Only the independent
  model runs. No captured artifact is executed.
- Runtime logs: offline.log retains the static edges, equal rows and five
  rejected in-memory corruptions. Reproduce with

```sh
p=research/work-items/RE-012-node115-i3921-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" > work/i3921-b.log
diff -u "$p/offline.log" work/i3921-b.log
```

Row 00 reports entry size, value and hash offsets, reply size and old
value offset. Rows 01..30 show length, index, retained key ID, first four
value words, drop call bit and ordered frees. Empty and UTF-8 text, absent
and present address, false and true each cross append, old null, old true,
old empty and old allocated String. The same-length unequal coin key
precedes user. IDs 11/22 denote resident/incoming user, 55 old text,
77 new text. Zero padding is a model convention for inactive words.

## Inference and limits

Field and type names are inferred from callers and registered helpers.
The static oracle combines checked operands with manually interpreted
path conditions. Byte labels test transfers, including the final qword,
without assuming initialized padding. The fixture abstracts allocation,
hash probing, capacity growth and addresses. It compares layout and
ownership events, without testing text contents, native execution, panic
or unwind behavior, general map equality, full HTTP replies or state
queries. The writer extent misses stand. No normalization or byte credit.
