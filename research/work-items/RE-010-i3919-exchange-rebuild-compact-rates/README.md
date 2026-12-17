# RE-010 #3919: compact funding-rate lookup and settlement

- Component: exchange; search specialization depends on Rust alloc/core.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Initial source: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
  Updated main: `a3b36188d87ce1d2586de20425b261b58850664f`.
- Status: observed compact lookup and caller bindings; independently authored
  owned-state recovery; **unequal compiler/target extents**, no identity credit.
- New implementation: packet-local `recovery.rs` adds `compact_rate_index` and
  `settle_compact_rates` to the MIT-owned settlement source from the initial
  revision. Existing tree-backed rate APIs retain their behavior in this probe.
  The production crate, registries, gates and prior evidence are unchanged.

## Missing work and overlap

The existing funding-user-source packet established rate lookup semantics and
its exact helper FDE, but its implementation accepted rates only as `BTreeMap`.
The later compact-position API likewise still required tree rates. This change
settles directly from sorted `VecDeque<(u64, f64)>` rates and compact positions,
including both physical slices, without copying rates into a tree. This is an
owned projection of the native compact variant, not recovery of hybrid-map tags.

Checked the exchange component's implementation paths, the empty #115 seed
catalogue, prior funding-user/premium packets, existing source, and byte-window
registry. The helper was unregistered at the initial revision and at fetched
main above. No changes to this crate appeared between those revisions.
Earlier static discoveries are credited to
`research/work-items/RE-006-node115-funding-user-source/`; the new results are the
compact-rate implementation, integration controls and full compiler comparison.

## Original observations

All coordinates below are ELF virtual addresses, exclusive ends. `comparison.json`
records parsed FDE offsets, body hashes, tool versions and complete branch edges;
`observations.tsv` retains compact raw instruction output and the caller excerpts.

- Lookup FDE `0x4551d60..0x4551e81`: 289 bytes / 92 instructions, file offset
  `0x4550d60`. Deque fields are capacity +0, buffer +8, head +16, length +24.
  Rows have stride 16; unsigned keys occupy the first word. Empty lookup returns
  error/index zero. Wrapped lookup selects a physical slice by comparing the
  first key of the second slice, then adjusts a found/insertion index to logical
  order. Comparisons use unsigned `seta`/`cmova`, not signed comparisons.
- Settlement FDE `0x4205370..0x4205dde` directly calls that helper at
  `0x42055bd` and `0x4205cf2`. The first is the timestamp-present compact-rate
  path; the latter is its absent-time validation path. Both check the returned
  tag and index bound, calculate `(head + index) mod capacity`, and fetch the
  rate at row +8. Full asset keys are searched; modulo 10,000 is applied later
  for the oracle index. Signed-zero rates skip; NaN rates continue.
- Both FDEs are parsed from `.eh_frame`; all retained caller facts are decoded
  from the caller's actual FDE start. Every branch in the lookup terminates at
  an instruction boundary within its FDE. These are focused caller xrefs, not a
  whole-ELF caller census.
- Original and rebuilt lookup bodies have **zero calls, zero RIP-relative data
  references and zero body relocations**. No callee or constant relocation is
  concealed by normalization. Native caller allocation, diagnostics and unwind
  dependencies remain outside this helper comparison.

## Compiler comparison and tests

`probe.rs` calls the packet recovery library API. Two separate locked/offline Cargo release
build directories and rustc object builds yield identical objects. Compiler:
Rust 1.95.0 (`59807616e`), LLVM 22.1.2; probe edition 2024, `-C opt-level=3`,
`--crate-type=lib --emit=obj`; Linux x86-64 default CPU and unwind settings.
The packet has its own Cargo manifest/lockfile, no external dependencies, and
no top-level crate. It reuses the independently authored settlement logic under
MIT; only the compact-rate extension is new.
Rust std/alloc/core reuse retains MIT OR Apache-2.0 licensing; new code is MIT.

`rebuilt.hex` is the unchanged complete compiler STT_FUNC: **291 bytes / 93
instructions**, compared with the entire 289-byte FDE. Raw equality is false;
first difference is offset `0x43`. The target shares its final return path,
whereas the compiler duplicates a move/return suffix and changes branch offsets.
No padding, truncation, normalization, placement or transplanted instructions
are used. No aligned-byte percentage is claimed for these unequal extents.

`check.rs` executes only newly compiled Rust:

- 147,840 queries over every length 0..32 and head 0..63, including 496 wrapped
  shapes, compare against independent linear expected indices. Keys include
  zero, gaps, 2^63 and u64::MAX; rate NaN payload bits are preserved.
- Signed-comparison and first-slice-only mutants disagree in 51,864 and 20,271
  cases respectively. Five additional static mutations change signedness,
  stride, logical index adjustment, caller target and rate offset; all fail
  semantic checks with the digest check deliberately bypassed for the controls.
- Both compact stores wrap in a settlement case with full keys sharing an
  oracle index. Explicit expectations check payments, balances, accumulators,
  largest notional and the preserved NaN rate bits. Missing rates, signed-zero
  rates, absent timestamp, index-before-zero and earlier writes on late faults
  are covered. Another 256 cases agree with the established tree-rate contract.
- Four packet tests pass at test-harness optimization levels 0 and 3. The six
  existing crate tests are compiled against the recovery library in both
  debug/release profiles and pass, including the prior 7,000 reference cases. The prior static verifier passes. Clippy and formatting pass.
- Baseline source compiles, but the same packet tests reject it with E0425 for
  the absent compact-rate APIs. An initial baseline-test setup used an invalid
  rlib filename; that setup failure was corrected before recording the run.

## Integration constraint and verification

Initial `make doctor verify` passed. The first production-crate integration
passed focused tests but `make verify` rejected it:

```text
verify_packets: Packet file digest mismatch: src/node115-funding-settlement-user/lib.rs
make: *** [Makefile:14: verify] Error 1
```

The immutable `RE-006-node115-funding-user-source/MANIFEST.sha256` pins that
file. The verifier has no superseding-manifest mechanism. This worker cannot
modify prior evidence, so the production edit was restored byte-for-byte and
the tested recovery moved into this new packet. No verifier was bypassed or
changed. A coordinator-reviewed integration must resolve that historical source
pin; this packet alone does not add an API to the production crate.

The first Git pull failed with `fatal: fetch-pack: invalid index-pack output`;
a 45-second fetch timed out. The subsequent 180-second fetch and fast-forward
pull succeeded to the updated main revision above before publication.

## Reproduce and limits

From the repository root on the assigned Linux box:

```sh
bash research/work-items/RE-010-i3919-exchange-rebuild-compact-rates/check.sh
make doctor verify > work/worker20/final-doctor-verify.log 2>&1
```

The script rebuilds twice, runs the owned-source tests and prior static verifier,
checks compiler symbols/relocations/FDEs/CFGs, and compares regenerated records
with this packet. Transient objects and baseline errors stay under ignored
`work/i3919-compact-rates/`; `offline.log` records the successful focused run.
At most two build jobs are used. No captured code is executed or emulated.

Premises: sorted unique full rate keys, valid owned deques, successful allocation,
normal binary64 arithmetic, and the existing settlement diagnostic-continuation
premise. Unsorted or duplicate rate keys are not a validated map contract.
Physical native hybrid dispatch, native object ABI, allocator/unwind identity,
outer parallel settlement and whole-ELF identity remain unproven. The two-byte
compiler extent mismatch remains open. Next: resolve the source-pin integration constraint and establish the original codegen
conditions for the shared return suffix, then recover native hybrid dispatch.
No gate change or full helper/runtime identity is requested.

## Resumed validation

Resumed on 2026-12-17 with the packet uncommitted and preserved all recovery
files. Fetched origin/main `51380396669285a5593aaed6525116922d3c9dec`; no intervening changes
touch the settlement crate or this packet. Re-ran the complete `check.sh`
successfully, including exact regeneration of comparison.json, rebuilt.hex and
observations.tsv. `make doctor verify` passed (9,667 manifests / 70,645 entries);
verbose output is retained under `work/worker20-doctor-verify.log`.
The resumed focused output is `resumed-check.log` in this packet.
Full suite and catalogue validation remain coordinator-owned. No inventory or
literal interpretation changed, so `make reproduce` was not required.
