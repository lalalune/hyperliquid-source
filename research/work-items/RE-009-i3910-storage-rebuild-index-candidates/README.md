# RE-009 / #3910: index builder value candidates and consumer selection

Component: storage. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `0855cbcd531763004acc42f240eb7054a2ed36b3`.
Fetched and inspected origin/main:
`a3b36188d87ce1d2586de20425b261b58850664f`.
Independent MIT Rust extension:
`src/node115-db/src/block_reader/index_value.rs`.
No gates or shared/generated registries changed.

## Missing behavior and overlap

The preceding index-encode packet supplies the individual encoder, but leaves
its caller integration open. This packet implements the missing state that
produces both value candidates, and the consumer's choice between them.
The fetched main has no additional storage-code changes beyond lacking that
prior encoder increment (integration was still pending). Existing index policy,
index decoder and restart-reader packets do not implement this writer state.
The authenticated seed catalogue contains no inferred reference-address seeds.

This is RocksDB dependency behavior, not newly attributed first-party code.
The vendored dual-licensed RocksDB `table/block_based/index_builder.h`
was consulted as a naming/layout lead; the observed #115 instructions below
establish the implemented behavior. No upstream implementation was copied.

## Observations

Coordinates are original ELF virtual addresses, not file offsets or rebased
Ghidra addresses. `observations.json` authenticates complete indexed FDEs,
their FDE file offsets, exact body SHA-256 values and every direct/indirect
control transfer. `selection.asm` retains only the relevant original
instructions. Replay decodes all 2,534 bytes across three FDEs without gaps,
and checks internal direct destinations against instruction boundaries.

- `0x6145440..0x614578a` (842 bytes): the caller passes ECX=0 for the
  unconditional encoder call at `0x614553f -> 0x61680c0`. The first-key
  flag comes from object +0x15a; the key pointer/length are +0x170/+0x178.
  At +0x158 the delta-enable byte gates the second call. The previous handle
  is at +0x160/+0x168. Both words must be zero to suppress delta encoding;
  testing only size, only offset, or requiring both nonzero is incorrect.
  The second call at 0x6145577 receives that previous-handle address.
  The current handle replaces it at 0x61455b7 before either block-builder
  call. This store also occurs when delta encoding is disabled.
- The full-key builder at object +0x18 is called at
  `0x61455d7 -> 0x612a1b0`. If the sequence flag at +0x159 is zero,
  the user-key builder at +0xb8 receives the same value candidates at
  `0x6145623 -> 0x612a1b0`, with eight bytes removed from the separator.
  The captured first-key length is cleared afterwards at 0x614562f.
  This packet records that handoff but does not implement separator
  shortening, comparator dispatch, first-key capture, or key-block building.
- `0x6145790..0x6145aea` (858 bytes) corroborates the same candidate
  flow at object offsets shifted by +0x18. Encoder calls are 0x6145897
  and 0x61458cf; consumer calls are 0x614592f and 0x614597b.
  The public-source naming suggests a hash-index wrapper; this attribution
  is an inference, not a recovered class/vtable identity.
- `0x612a1b0..0x612a4f2` (834 bytes): R14 counts the shared key prefix
  in the byte comparison loop at 0x612a390..0x612a3a4. At 0x612a29a
  a zero shared count takes the absolute slice from RBP. Otherwise the
  byte at builder +5 must enable value deltas before selecting the delta
  slice saved from RCX, at 0x612a4a8. Restart handling explicitly zeroes
  R14 at 0x612a45c. Therefore **zero shared prefix requires an absolute
  value even away from a restart**. There is no empty-delta fallback check.

The scanner found nine direct-call candidates to the encoder in .text:
0x614553f, 0x6145577, 0x6145897, 0x61458cf, 0x6145fe6,
0x6146387, 0x6146693, 0x61466d5 and 0x61684eb. Only the first four
are resolved here through full caller CFGs; this is not a complete
indirect-call/vtable census.

## Implementation and checks

`IndexValueEncoder` holds fixed flags and a zero-initialized previous handle,
uses the observed null sentinel as its authored initial state (native constructor
coverage remains open), produces absolute and optional delta bytes using the preceding recovered
encoder, and advances the previous handle. `IndexValueCandidates::selected`
uses the actual shared-key byte count. Rust API ownership and Vec layout are
authored choices, not C++ layout claims. As in the observed consumer, an
inconsistent caller can select an empty delta; this API does not invent a
fallback. Normal callers must pass zero for the first entry and restarts,
and provide the captured first key when enabled.

From the repository root in the authorized Linux checkout:

```sh
make doctor verify >work/storage-followup-doctor-verify.log 2>&1
bash research/work-items/RE-009-i3910-storage-rebuild-index-candidates/check.sh
(cd research/work-items/RE-009-i3910-storage-rebuild-index-candidates && sha256sum -c MANIFEST.sha256)
```

`check.sh` authenticates the target/FDEs, checks 14 instruction anchors,
builds the actual Rust file in debug and optimized overflow-checked modes,
runs four new tests in each mode, runs the existing 13 storage unit tests
and three index-value tests offline/locked with at most two jobs, and rejects
six compiled implementation mutants. Tests cover both flags, all four
zero/nonzero previous-handle combinations, transitions back to the sentinel,
first-key contents and empty keys, wrapping size/offset arithmetic, zero and
nonzero shared prefixes, missing-delta preconditions, all truncated prefixes
of selected first-key values, and trailing-byte preservation.
Mutants alter the null predicate, state update, prefix selection, delta flag,
or first-key flag. Raw successful output is in `validation.txt`; mutant
failure output remains under ignored `work/worker06/index-candidates/`.

`make doctor verify` passed before editing. Its verbose output stays in
work; packet replay, focused tests, formatting, manifest and diff checks are
the increment's final validation. No inventory/literal interpretation changed,
so `make reproduce` is not applicable. Full-suite and catalogue checks
remain coordinator-owned. No captured code was executed or emulated.

## Remaining gaps

This closes a bounded caller/consumer contract, not the database lookup or
whole SST writer. First-key capture/reset is still caller-owned in the Rust
API. Full key/restart encoding, separator shortening, partitioned callers,
C++ ABI/allocator/exception behavior, indirect comparator and vtable identity,
and complete helper/data closure remain open. Direct calls and PLT transfers
are enumerated, not treated as raw relocation equivalence. No compiler-produced
byte comparison, masks, source/target raw-equality credit or full identity is
claimed. The prior encoder's varint/string helpers remain its evidence
dependency. Next: integrate this selection into an independently validated
index-entry block encoder using the actual shared-prefix and restart counters.
