# RE-001 / #11358 / #3929: completed mode-2 startup metadata gate

Component: node-runtime / ABCI startup. Worker 21. Target: Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `1adeb7f9141e8f00ffc700769619bc631a1c700f`; final fetched reference
`18f4691b7180dcc962889c0f3e962ed9080127b3`. The final comparison records the
unchanged main.rs and cli.rs, unchanged engine startup prefix, and unchanged
version-equality leaf. Main added a directly relevant startup helper while this
packet was being authored. It is compiled directly from `git show 18f4691b7180dcc962889c0f3e962ed9080127b3`
and checked alongside the base equality helper without altering the checkout.

This closes a bounded **validation link**: the latest startup helper must
release acquired metadata before returning to the completed-state handoff,
including decoder failure and version mismatch, while acquisition failure must
skip decoding and metadata destruction. The target's ordered cleanup/return
path and the caller's success-only handoff are connected by a new offline Rust
lifetime test. The independently authored packet also tests full-width equality,
error payload propagation and chain-byte forwarding. Latest main already
supplies the cache/decode/equality composition; this packet does not claim to
have introduced that shared helper. It does not wire a production node, close
#11358 or #3929, or advance any acceptance gate. Edits are packet-only.

## Observations from the target

Addresses are ELF virtual addresses, not rebased disassembler addresses.
The checker has an actual unwind extent `[0x595aff0,0x595b1a0)`; all 432 bytes
are decoded without gaps. The caller extent is `[0x2af0660,0x2af45e1)`;
selected call-site windows are not represented as separate functions.

1. The completed mode-2 arm copies 0x3b8 bytes, loads the pointer at copied
   result +0x380 into R14 (`0x2af07aa`), then **loads the value** at state
   +0x18 into RSI (`0x2af07b2`). It does not pass the address of that word.
   EDI receives future +0x22. The call at `0x2af07ba` uses relocation slot
   `0x64e7468`, whose RELATIVE addend is `0x595aff0`.
2. The checker saves RSI in RBX and EDI in EBP. It supplies the relocated
   `node_metadata` name to `0x59429e0`, then the resulting path buffer to
   `0x50db530`. The latter writes at stack +0x10. At `0x595b05d`, NEG of
   its first qword followed by JO recognizes exactly `0x8000000000000000`.
   That branch returns its second qword (R14) immediately, without invoking
   the decoder or the cache-object destructor below.
3. The other arm stages the cache object at stack +0x88. It calls
   `0x50d9c50` with output at stack +0x10, that object, the zero-extended
   saved chain byte in EDX, and zero in ECX. Output dword tag 1 selects
   its second qword as the return payload and skips equality.
4. Otherwise the qword at stack +0x40 (decoder result +0x30) is compared
   against RBX with a 64-bit CMP. Equality sets R14 to zero. Mismatch
   passes two formatting operands, first the incoming state version and
   then the decoded metadata version, to `0x5966e00` and keeps its result.
   Both decode arms call `0x5955f30` on the staged cache object before
   returning R14 in RAX. Exception cleanup is present but not modeled.
5. The caller tests RAX and diverts nonzero to `0x2af3815`; only zero
   reaches the normal 0x3b8-byte result copy at `0x2af07da`. In the upper
   poller, the call to this future writes stack +0x3e0. Pending tag 2 exits;
   the completed route separately reads stack +0x760 (= result +0x380)
   into RBP and supplies it to engine builder `0x5a6bfb0` through
   relocation slot `0x64e7440`.

The full path between the two upper-poller excerpts is established by the
existing [mode-2 route packet](../RE-012-node115-nonvalidator-mode2-startup-route/README.md),
whose verifier was rerun successfully, including its 101-instruction handoff
and 10 corruption controls. Its own aliasing/callee assumptions remain.
The catalogue's digest-bound seed candidates were inspected: no entry names
0x595aff0. Boundaries here come from FDE decoding and instructions, not seeds.

## Inferences and comparison with reconstruction

“Cache acquisition failure”, “decoder failure”, and “metadata version” are
semantic labels for the observed tag/return contracts. The named input and
mismatch descriptor support these labels. The injected Rust boundaries accept
only valid completed result shapes; they do not implement either opaque callee.
The format descriptor starts at 0x431d79, with first text byte at 0x431d7a.
No inventory-derived address is used without checking target bytes.

| Startup subsystem / stage | Existing reconstruction at the compared commits | Result of this inspection |
| --- | --- | --- |
| CLI and ordinary run dispatch | `src/hl-node/src/main.rs` calls `prepare_non_validator`; dry-run and HTTP use separate paths | Ordinary startup stops at preparation/disabled listener reporting; this packet does not equate dry-run with target startup. |
| Chain/artifact preparation | `src/hl-node/src/cli.rs::prepare_non_validator` rejects Local and loads `GossipArtifacts` | Available pre-listener boundary; not an implementation of the metadata check. |
| Listener, alerter, output and gossip configuration | `bind_then_resolve` awaits injected bind, consults the setting, opens output, then resolves gossip | Library composition exists; main does not call this continuation. Individual subsystem bodies are not revalidated here. |
| Local checkpoint / catch-up | `check_checkpoint`, `CheckpointHandoff`, `CatchUpPeers::restore_state` in cli.rs | Separate injectable library paths. Prior target route evidence establishes the mode-2 source; this packet starts after it completes. |
| Metadata version gate | `src/node115-abci/src/state.rs::validate_hardfork_version` | Correct full-width equality leaf; at the base only its integration tests call it. Latest inspected main adds `validate_startup_hardfork` around the unchanged equality leaf. Its only callers remain tests. This packet tests the actual latest helper, including metadata lifetime through the handoff; existing startup_hardfork.rs tests do not observe destruction. |
| Engine and storage opening | `src/hl-node/src/engine.rs` calls `validate_state_hardfork_not_newer` on checkpoint metadata | This is a different inequality check; it cannot substitute for the target's equality against node metadata. Engine/storage/EVM execution internals remain outside this packet. |

## Reproduce

From the repository root on the authorized Linux checkout:

```sh
python3 -B research/work-items/RE-001-i11358-w21-startup-metadata-gate/replay.py
(cd research/work-items/RE-001-i11358-w21-startup-metadata-gate && sha256sum -c MANIFEST.sha256)
```

The default replay checks the complete artifact digest, FDE bounds, selected
instruction encodings, two call relocations, metadata-name relocation, frozen
raw-window records, seven in-memory corruption controls and the audited source
scopes against the pinned latest-inspected main revision. It copies the exact base equality helper and the latest reference startup
helper into ignored `work/w21-metadata-gate/equality.rs` and `latest_startup.rs`
(with only a `use std::fmt` prelude for the latter), then compiles startup.rs
with rustc 1.95.0
(`--edition=2024 --test -C opt-level=2`). No Cargo graph is invented and no
package is downloaded. Only the authored test executable runs; compilation
is sequential. Both excerpt hashes and both source-revision file hashes are recorded.
The final source diff is preserved in reference-diff.patch.gz. The updated
engine code is confined to staking summaries. The new startup helper and its
existing tests were read before adding the lifetime test.
Default replay reads those two immutable Git revisions, so it remains usable
after coordinator integration. Collection verified the base checkout and latest
fetched main; `--record` requires that exact pair. Replacing either revision
requires a new source review.
`--record` is the explicit maintainer operation to refresh measurements.

Seven Rust tests cover 468 cases. The first five cover 364 cases: a successful ordered transfer, four nonzero
cache-error payloads, three decoder-error cases, a 10-by-10 version matrix
and all 256 forwarded chain bytes. Chain-byte forwarding does not claim that
all those chains are valid in the real decoder. The version matrix includes
both u32 and signed-u64 boundaries and u64::MAX; mismatches cannot call the
handoff. The decoder's zero fourth argument and incoming state ownership are
also checked. Two additional tests exercise the actual latest helper over the
same 100-pair version matrix and four lifetime paths. A Drop-observed metadata
object must remain alive during resolution, be released on decode error or
mismatch, and be released before successful handoff. Acquisition failure must
never construct that object. This directly covers the native destructor call
at 0x595b151 and its bypass at 0x595b060. A counterfactual source build
inserts `std::mem::forget(metadata)` after successful resolution; the lifetime
test must reject it (exit 101). The unmodified helper passes. The rejected
output is retained in mutation-output.txt.gz. Expected branch outcomes follow the pinned comparisons, rather
than a second invented protocol implementation.

Exact compiler/tool versions and options are in tools.json. Machine-readable
records and compact Capstone disassembly are in measurements.json; GNU raw
exports are in raw-disassembly.txt.gz. No normalization masks or transplanted
machine code are used. This is behavioral contract testing, not byte identity
of independently compiled functions. Helpers, allocations, cache parsing,
relocations outside the named slots and whole-ELF closure remain unmeasured.

## Validation and limits

`make doctor`, `make verify`, and `make reproduce` passed; logs are under
`work/w21-*.log`. Doctor reports Ghidra unavailable; the static workflow used
installed binutils, Capstone, pyelftools and the repository FDE parser.
The first new replay failed closed because an excerpt ended mid-instruction
at 0x2aec195. It now ends at 0x2aec18c, immediately after the RBP load.
The failed boundary was not used as evidence. Seven Rust tests and seven static
mutations pass after correction. A later strict whole-file comparison correctly
rejected changes fetched into engine.rs and state.rs; those diffs were reviewed
and the comparison was scoped as described above. The newly arrived helper is
compiled and tested, not assumed equivalent from its name. Validation details are in validation.json.
Coordinator retains responsibility for the full suite/catalogue checks.

No captured artifact was run or emulated, no socket was bound, and no metadata
file was opened by the Rust tests. Cache/parser results are synthetic boundary
fixtures, not a real #115 state fixture. The Rust model deliberately omits
native layout, pending/resume states, allocation identity, destructor
internals, unwinding and exact error text. Only the logical release ordering
of the latest helper is tested with Drop. Nonzero error handles in the tests model the
caller's observed nonzero branch, not arbitrary malformed native return values.

Next bounded task: close the metadata decoder's chain-specific schema and
then integrate the latest gate between completed state restoration and the real
engine constructor. Production startup and container acceptance remain open.

The original worker checkout c47c00bdeafc8d52b1e40bdb9647ce920d28e067 and the public baseline 1adeb7f9141e8f00ffc700769619bc631a1c700f have identical Git trees under `src/`. The replay uses the public baseline so that a fresh clone can recover the same source inputs.
