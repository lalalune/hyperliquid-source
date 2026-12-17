# RE-001 / #11361 / #3929: settledOutcome borrowed-response lookup

Component: info-api; worker 41. Target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Complete selected FDE: **0x469b1d0..0x469b4ae**, 734 bytes, ELF virtual addresses.
New independent MIT Rust candidate: `lookup.rs`. No shared source, HTTP handler,
integration, existing evidence, registry, or progress change. No numerical
reconstruction credit or full-scope gate is requested.

## Question and change

How does the state lookup used by settledOutcome construct its borrowed question
response, including missing, out-of-range and inconsistent lookup results?
The earlier worker packet reconstructed the owned-detail conversion at
0x2f173b0 and explicitly left this lookup unresolved. This packet reconstructs
this different complete native function's normal branch semantics at explicit
map-helper boundaries. It does not repeat the earlier owned-string conversion.

The checkout was dirty with an untracked w11n41 packet. The existing branch and
that packet were preserved. `duplicate-check.json` records HEAD, the available
origin/main snapshot, and coordinator/w14, with their exact commits and empty
registered overlap results. No fetch, pull, target execution or network request
was performed. No existing registered source was modified; new Rust uses only
std, with no Cargo dependencies or invented graph.

## Evidence and attribution

`evidence.json` pins the full artifact digest, focused bytes, FDE prefixes/header
records, relocation entries and ancestry ranges. `target.asm` retains the entire
734-byte function, including the excluded unwind tail. `capture.py` regenerates
these observations using pyelftools and GNU objdump; no inferred source is copied.
The extraction and interpreter infrastructure adapt MIT code from the prior
w13n41 packet, with fresh extraction and verification against #115. Replay is
self-contained and needs neither that packet nor historical Git objects.

The request-name relocation at 0x643ace0 identifies settledOutcome. Dispatch slot
48 at 0x600120 reaches 0x2975ca3, which calls 0x29698d0. Its follow-up query uses
vtable slot 0x64431c8 -> 0x297e840. That poll uses slot 0x64428d8 -> 0x2979e70,
which calls 0x29c7e40 -> 0x2a3ceb0. The latter calls the owned converter through
slot 0x64e7070 -> 0x2f173b0. Its call at **0x2f173d2**, via slot 0x64e8be0,
reaches this selected function. Replay verifies actual call encodings, relocation
records and instruction boundaries within parent FDEs. This ancestry is reused
context for the new lookup recovery, not a claim of newly discovered dispatch.

`catalogue-subset.json` retains exact relevant seed records, rather than pinning
a changing full catalogue. The FDE ledger marks this range without a registered
window. The foundation ownership seed labels it `library-location`, unknown
source `?`, dependency lead `indexmap`. That is a conflicting coarse attribution,
not proof that this response conversion is a public dependency implementation.
The binary ancestry supports use by settledOutcome; exclusive ownership and
original source identity remain unresolved. Nothing in that seed is copied as
source or counted as reconstructed dependency bytes.

## Observed semantics

The arguments are destination RDI, u64 query ID RSI, primary state RDX and
secondary state RCX. Result tag is at output +0; detail tag +8, ID +16 and
borrowed pointer +24. Only explicitly written bytes change in the fixture.

* Primary state has count +0x130, entry base +0x128 and ID limit +0x1b0.
  Empty maps miss. A singleton compares entry +0x70 directly. Larger maps use
  helpers 0x47172c0 and 0x3ed2b10. The first lookup requires return RAX == 1.
* On initial hit, the lookup repeats. The multi-entry repeat tests AL bit 0,
  then checks index RDX against the count, then checks base for null. Success
  writes outer tag 0x1a2, detail variant 0, query ID and base + index * 120.
  Repeat miss or null base writes only outer error tag 0xfd. Bounds failure
  reaches GOT slot 0x64df620 with index and count.
* On initial miss, the function calls 0x46ec470 with a local 0xfd-tagged value.
  If query ID >= limit (unsigned), it writes error 0xfd and ID at output +8.
  Otherwise it checks the primary registry again. A newly found result writes
  error 0xff and ID. This branch is tested with deliberately inconsistent
  helper replies; its reachability with immutable native state is unresolved.
* If still absent, a second local error cleanup call precedes the secondary
  lookup. Its count is state +0xa0, base +0x98, singleton key entry +0x58.
  Multi-entry lookup uses 0x47172c0 and 0x3ed24b0; it tests AL bit 0, checks
  index against count, then base for null. A hit writes outer tag 0x1a2,
  variant 1, query ID and base + index * 96. A miss writes tag 0x1a2 and
  detail variant 2, preserving remaining output bytes.
* The normal return value is the destination address. Inputs are not written.
  Address arithmetic wraps at 64 bits. No string is cloned in this function.

Names `primary`, `secondary`, `limit`, `Found`, and `Absent` are inferred.
The numeric error tags are observed, but their native enum names are unknown.
Map helper internals are not analyzed: replay supplies their return pairs, with
an opaque token for the first helper. The 0x46ec470 call is treated as cleanup
of the local tagged value; its implementation and side effects remain open.

## Reproduce and compare

From repository root, no required arguments:

```sh
python3 research/work-items/RE-001-i11361-w14n41-question-lookup/replay.py
(cd research/work-items/RE-001-i11361-w14n41-question-lookup && sha256sum -c MANIFEST.sha256)
```

Replay authenticates the full ELF and focused records before interpreting any
instructions. Capstone decoding drives the Python instruction interpreter; it
never executes target bytes. Rust is compiled with
`rustc --edition=2021 -C opt-level=3`, and only that new executable and its tests
run. `tools.log` records rustc 1.95.0, Python, Capstone, pyelftools and binutils.
No normalization masks or binary transplantation are used.

The Rust core accepts registry descriptors and explicit helper results and
returns a typed reply. Its adapter supplies synthetic base addresses and packs
observed fields into a sentinel-filled 112-byte output. Those numeric addresses
are fixture identities, not host pointers; this is a semantic candidate, not
an established native Rust layout or lifetime-safe map implementation.

`offline.log` records 5,914 exact output/cleanup-count comparisons covering empty,
singleton and multi-entry maps, both variants, absent/error cases, unsigned ID
boundaries through UINT64_MAX, index/count boundaries, pointer-null order,
wrapping strides, and noncanonical helper-tag controls. Three Rust tests pass.
Four evidence corruptions (digest, body, FDE extent, relocation), five Rust
mutants (limit, stride, tag test, bound, error tag), and four instruction mutants
are rejected. Instruction mutants deliberately bypass integrity verification
only to test the semantic comparator; ordinary replay retains every control.

157 of 169 decoded instructions are visited. The remaining addresses are listed
in the log: redundant cleanup after a success-tagged local, trap, and exception
cleanup/resume tail. The model stops at the bounds helper, assumed nonreturning.
The complete compiled `convert` symbol is **341 bytes**, versus target **734**;
raw bodies differ and both hashes are retained. No ABI/byte equivalence claim.
`initial-replay.log` retains the earlier passing 347-byte candidate before
moving fixture base addresses out of the core and into the adapter.

`relocation.log` records two passing final-source replays from distinct absolute
isolated roots containing only replay.py, model.py, lookup.rs, evidence.json and
the authenticated target. Temporary roots were removed. Replay requires no
machine-specific Cargo path, shared source tree, or historical commit object.

## Validation and limits

`make doctor` and initial `make verify` passed; doctor reports analysis-ready,
not exact-rebuild-ready, and Ghidra unavailable. `make reproduce` passed.
`make catalogue-check` failed on existing stale shared byte-coverage output;
its raw failure is retained and the shared catalogue was not regenerated.
The broad unsharded test suite was not run, per assignment. Focused replay,
Rust tests, isolated-path replays, manifest verification and git diff whitespace
checks cover this packet. Final repository verification is in `verify.log`.

This recovers the complete selected function's normal conversion decisions,
not helper closure. Native map lookup, hash/bucket-token semantics, cleanup,
panic/unwind behavior, original enum ABI, valid backing-pointer lifetimes,
state synchronization, JSON encoding and integrated endpoint behavior remain
open. Synthetic noncanonical tags, inconsistent lookup replies, enormous counts
and null multi-entry bases are machine-branch controls, not claims of valid Rust
states. Singleton null pointers are invalid and deliberately excluded. Padding
preservation in fixtures does not establish semantic meaning for native padding.

Next bounded question: establish the contracts of the two map-lookup helpers and
the 0xfd/0xff error variants before connecting this candidate to native state.
