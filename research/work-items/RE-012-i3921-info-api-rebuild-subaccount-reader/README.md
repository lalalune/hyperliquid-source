# RE-012 #3921: recover the owned subAccounts reader

Component `info-api`. Sole target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and initial fetched main: `2d65fbbc2e27abef5b81df19bac953bd982b7eb6`.
Independently authored MIT Rust; static target inspection only. No gate changes.

## Missing implementation and result

`src/info-api/src/subaccounts.rs` now implements the request-consuming reader,
ordered collector and owned row construction described by the earlier
`RE-012-i3921-info-api-ownership-subaccount-rows` packet. That packet supplied
static observations but explicitly no Rust implementation. Existing
`response/extended.rs` encodes already-supplied rows; it does not construct them.
The new public module makes this logic available in the existing info-api crate.
It does not replace the HTTP handler's existing precomputed snapshot adapter.

The pending prior worker-42 commit `ea8ea2bfa` adds resolved clearinghouse JSON
in `response/account.rs`, `response.rs` and `handler.rs`. None of those files is
changed here. Earlier worker-42 serializer/time/coin relocation work is not
repeated. `git log --all`, component implementation paths and relevant packets
were checked before selection. The current seed catalogue has no inferred
address seeds. No shared registry or generated catalogue is edited.

Implemented behavior:

- Consume an owned context-name/user request; reject context names over **100
  UTF-8 bytes** before invoking either lookup. This is the observed `0x158`
  branch, exposed as a safe error variant, not a guessed native wire error.
- Select context first and preserve its error value. Then look up the requested
  user's rows. Preserve missing (`None`) versus present empty (`Some([])`).
- Iterate source rows without sorting or deduplication; clone each name into
  independent storage. The selector length bound does not apply to row names.
- For each sub-account address, call clearinghouse projection with the selected
  context, then spot projection with mode=true. Copy both 20-byte addresses.
  Return an owned row only after both helpers complete.
- Rust ownership releases completed rows and a partially constructed row if a
  later callback unwinds. Tests exercise this with independently authored
  callbacks; this is not execution of the captured cleanup machinery.

The `Snapshot` trait explicitly retains unresolved context/index lookup and
state-producing dependencies. It supplies no fabricated state or default
helper result. Assumptions are valid Rust strings, stable snapshot, normal
helper returns or ordinary Rust unwinding, and successful allocation. Native
pointer layouts, allocation exhaustion, exception tables and malformed native
memory are outside this safe API.

## Original evidence

All coordinates are unrebased ELF VAs; reads map ELF section VAs to file offsets.
Replay authenticates the entire target and rechecks actual FDE extents, CFG
instruction boundaries, bytes, calls and relocations. The previous packet's
59 anchors, eight normal reader CFG paths and nine semantic corruption
controls are reused and attributed, not counted as new discoveries.

| Body | Full FDE extent | Role |
| --- | --- | --- |
| Reader | `0x297acc0..0x297ae87` | context length, selection, lookup, optional collection |
| Collector | `0x234e4a0..0x234e5ed` | 64-byte input / 344-byte output rows |
| Constructor | `0x2cfa630..0x2cfa7f2` | name copy, helper calls and address transfer |
| Serializer witness | `0x2f135d0..0x2f13743` | confirms field meanings |
| Collection drop | `0x2313690..0x23136ec` | drop initialized rows then free capacity*344 |
| Initialized-prefix drop | `0x2329000..0x2329147` | length-controlled row walk and nested drop |
| Clearinghouse drop | `0x2e021a0..0x2e0221f` | 144-byte position rows and their owned names |

`observations.txt` adds 18 byte-bearing instruction anchors and complete-body
hashes. Fresh constructor checks show the sub-account address comes from input
+24, its clearinghouse descriptor is `(0,state)`, R8 is zero (no preselected
account), and spot receives the same state with ECX=1. Context selection uses
GOT `0x64e6a68 -> 0x446af70`; the reader xref is `0x2a4b744`. The earlier packet
checks the actual request-name table and serializer keys.

New cleanup inspection follows the collector's exception edge through
`0x2313690 -> 0x2329000`: the latter reads initialized length at vector +16,
walks 344-byte rows, releases each cloned name at +168/+176, then clears the
nested position rows at +192. Position rows advance by 144 bytes. The final
spot-drop call is `0x2314660`; its body remains unclosed here. Constructor,
collection drop and nested position drop use the same deallocator relocation
`0x64df4a0 -> 0x635de30`. The drop addresses are not guessed from names or
same-length catalogue candidates. In particular, the registry's existing
92-byte clap candidate at `0x2313690` is explicitly unmatched and supplies no
semantic proof for this packet.

These observations support ownership and helper ordering. No LSDA callsite
assignment, complete destructor closure or whole-function byte identity is
claimed for the new generic Rust implementation.

## Reproduce

From repository root, with cached local dependencies, rustc 1.95.0,
Python 3, Capstone 5.0.7 and pyelftools:

```sh
python3 -B research/work-items/RE-012-i3921-info-api-rebuild-subaccount-reader/replay.py
```

No arguments, target execution, network or tracked-file writes. Transient
builds/logs go under `work/worker42-round7/replay-*`. Rust tests execute only
independently authored code. Replay builds the five contract tests twice with
`--edition=2021 --test -C opt-level=2 -C overflow-checks=yes -C debuginfo=0`,
checks identical executable hashes, runs both, and rejects seven compiled
source mutations. These alter the length boundary, byte/character counting,
address supplied to helpers, spot mode, final-row inclusion, master copy and
iteration order. Four additional target instruction mutations and the prior
nine controls are rejected by semantic assertions before whole-body hashes.

The integrated crate is freshly tested with `cargo test --offline --locked
--manifest-path src/info-api/Cargo.toml --target-dir <work-dir> -j2` (96 tests,
zero failures). The exact retained output is in `checks.txt`. Two-build equality
is reproducibility of this implementation, **not target machine-code equality**;
no relocation normalization, target-byte transplant or identity numerator is
used. No new dependency or lockfile is needed.

## Validation and remaining gaps

`make doctor`, `make verify` and `make reproduce` passed. Final verification
and freshness results are recorded in `validation.txt`. Full suite/catalogue
remain coordinator-owned. No checks were bypassed.

Outstanding: concrete live snapshot adapter and context/index backend,
clearinghouse/spot producer integration, native result-tag and allocator ABI,
complete unwind/helper/data identity, actual target differential execution
(which is not authorized), and whole-component/whole-ELF identity. The bounded
new contribution is executable Rust reader/collector/constructor logic with
static-grounded contract tests, not a complete `/info` implementation. Next
connect these owned rows to the pending resolved account serializer and the
existing spot-state writer once their snapshot adapters are established.
