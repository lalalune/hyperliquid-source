# RE-015 #3921 · Vault summary selector placement and cleanup on #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db. Non-UI, static target
analysis and independent Rust execution. Only this packet changes.

## Replay from repository root

With work/index/node-115-fde.tsv from make index, Python 3.12.3,
pyelftools 0.32, Capstone 5.0.7 and rustc 1.95.0 (59807616e), run

```bash
set -eo pipefail
p=research/work-items/RE-015-node115-new23-info-api-610-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" | cmp - "$p/offline.log"
CARGO_BUILD_JOBS=2 python3 -m unittest tests.test_info_vault_summaries_select_115
```

Use a fresh work/610 for a clean build. run.sh builds the existing locked
src/node115-info-vault-summaries-select workspace offline with two jobs.
The actual release profile has eight CGUs, ThinLTO and overflow checks
(the older RE-007 records.json profile says four). l/src/lib.rs contains
the record model, copied Option filter, cloned collection and a second set
consumer for code generation. The library declares serde, rmp, rmp-serde
and serde_json but this iterator uses std. b/src/main.rs drives exercise
and sets tikv-jemallocator. The separate boundary.rs links the resulting
rlib and checks the inclusive u64 maximum cutoff, a leader mismatch only
in byte 19, leader selection below cutoff, order and independent ownership
of a name and 24 children after changing and dropping the source.
No captured program runs.

## Observed evidence

The mapped inventory assigns 0x294ef80 to info-api. The rust-core row
node115-info-vault-summaries-select-294ef80 in RE-007-i3916-info-vault-summaries-select
has 510 raw equal bytes over the 542-byte FDE. RE-012-node115-vault-summaries-cache-read/selector-clone-data
compares payloads. Here check.py predicts all eight external fields and
compares the unwind path. The collector at 0x235d840 calls the selector at
0x235d85c and 0x235da10. The filter's unsigned jae at 0x294efb5 accepts
equality. The tag branch at 0x294efe2 takes that path for a non-Some
record filter. With Some, the 16+4 byte comparisons feed the mask test
and mismatch retry at 0x294f015. All local jump destinations decode at
instruction boundaries.

* The compiler's clone_subtree for [u8,20] keys and SetValZST has seven
  recursive FDE matches excluding 100 relocation bytes. Among 69-byte
  BTreeMap clone wrappers with the length and root tests, exactly one
  calls any of these seven. That independent wrapper at 0x246ca40
  supplies both 0x245e760 and its unwrap Location at 0x64304c0. The
  disjoint 0x2754c70 caller corroborates both. Neither selector operand
  selects a peer. The file suffix and map.rs line 306 column 46 agree.
  The local source path is 124 bytes versus 90 in #115 on this host.
* The verifier checks registered full-byte helper hashes and actual FDE
  ranges. Four unique GOT RELATIVE addends identify the two jemalloc
  functions, unwrap_failed and raw_vec::handle_error. Dynamic symbols
  resolve memcpy and the _Unwind_Resume jump slot, whose RIP-relative
  PLT stub is decoded separately.
* offline.log retains compiler hex, object relocation symbols, types,
  addends and predicted field bytes. Each signed value uses destination
  plus addend minus field VA. The object stays unchanged. All 32 raw
  differences are accounted for, 542/542 under these placements.
  Substituting another structurally matching recursive helper fails.
* FDE 0x115b720 uses a PC-relative LSDA pointer to 0x243cd8. All 24 bytes
  including padding match the compiler section. Its 17-byte call-site
  table protects [0x294f0af,0x294f170), including clone_subtree and
  unwrap_failed. The cleanup at 0x294f180 tests rbx, skips sdallocx when
  zero and resumes unwinding. This supports conditional release of the
  previously cloned name. Flipping bit zero of LSDA byte 13 moves the
  landing to 0x294f181 inside the first mov and fails the boundary check.
  The FDE instructions agree after stripping trailing DW_CFA_nop zeros.
  Full records differ (88 versus 84 bytes, placement and CIE references).

## Limits and checks

Candidate for coordinator review is the existing 0x294ef80..0x294f19e
row only, with 32 newly verified displacement bytes. Peer selection is
an inference within the indexed wrapper family. No new coverage range,
relinked ELF, identical source paths, personality equivalence, complete
collector, runtime exceptions or gate claimed. The earlier collector
mismatch remains (586 built versus 792 target bytes). No registry change.

make doctor passed. make verify exited 2 on unrelated packet digest checks
(src/evm-rpc/src/handlers.rs on ad6844e07f14ab6dfd197ca8284240c0fc5a440e,
src/exchange/src/perp_trade_limits.rs on the tested base after Boat sync).
The assigned crate was unchanged across that sync. The three focused
unittests passed, including the offline rebuild. The replay and manifest
checks passed. Public PR checks and integration remain with the reviewer.
