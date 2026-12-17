# RE-006 #3915: spot TWAP result reduction and failure continuation

Component: orderbook. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d7d851e7e8c2a5483092a2e32c60d9ad8cbc8529`. MIT, independently authored.

## Bounded result

The existing engine sums logical fills and advances on every result. It cannot
represent the native result consumer's keyed two-quantity fold or failure route.
The new public `twap::result_reducer` recovers that missing logical reduction:
successful tag 418 updates two totals; tag 200 uses an encoded-error bit gate;
other results request failure emission followed by removal. This is tested Rust
inside the existing orderbook crate. It is deliberately not connected to the
engine's different result representation. No gate or identity claim.

## Original observations

All addresses below are linked ELF virtual addresses, exclusive upper bounds.
`static.json` authenticates the target and actual .eh_frame FDE
`[0x5a124d0,0x5a12b49)`, preserves its hash, selected instruction bytes, all
direct/indirect calls, relocation bindings and focused caller edges.
Capstone completely decodes this FDE and checks direct branch destinations.
Selected facts cover the normal reducer and overflow continuations, not a
proof of every instruction's semantics.

* Caller `0x54bbafc` passes a 0xa0-byte result row to this consumer, then calls
  event flush `0x593cad0` at `0x54bbb29`. Earlier it calls due-slice collection
  `0x5a15720` at `0x54bb9c3`; that calls `0x5b2fd20` at `0x5a15b6d`.
  These edges are checked against their FDE owners. The collector and matching
  adapter are context, not reconstructed here.
* After user/order lookup, result tag +0 is a u16. Tag 418 takes the successful
  reduction. Rows have stride 0x288; first key/quantities are +0x258/+0x260/+0x268.
  Result +0x10 is the row pointer, +0x18 the count.
* Empty rows produce (0,0). For later rows, both quantities add with saturation
  and diagnostics **before** comparison against the first key. Any differing
  key discards the entire fold and stops. Individual rows are not filtered.
* Final aggregate is accepted iff first != 0 and first <= second. The zero test
  is encoded by wrapping first-1 and an unsigned comparison; equality is valid.
  A rejected aggregate becomes (0,0).
* Accepted quantities saturating-add into state +0x30 and +0x38 in that order,
  then call advance `0x5a13f70` at `0x5a1274d`. Overflow reports through
  slot `0x64e4ea8`, R_X86_64_RELATIVE addend `0x4524e40`. Both fold
  register-indirect calls load that slot; state-update calls use it directly.
* Tag 200 loads the word at result +8. Negative words select the index obtained
  by XOR with 2^63; nonnegative words select index 2. A 64-bit BT against
  0x07fc02f9 tests index modulo 64. A clear bit goes to advance without totals
  updates. Set bits go to failure formatting. Other non-418 tags use converter
  `0x4e4c690`.
* Failure conversion builds status via `0x5182640`, appends tag 4 to the
  0x2c8-byte event vector, stores its increased length at `0x5a128af`, then
  calls the take/removal helper `0x5a10560` at `0x5a128c6`.
  The Rust continuation describes that required ordering; it does not construct
  the event or implement the removal helper.

Names first/second intentionally avoid asserting quantity units. Lookup-selected
state layout is observed, while domain naming and successful-result meaning are
inferences from the caller and established TWAP state packets.

## Overlap and provenance

Fetched origin/main once successfully, as instructed, before selecting work:
`a3b36188d` (full ID in validation.json). Rechecked its scoped diff before commit.
It has not integrated the preceding spot-slice-units increment; no competing
reducer was found. Prior advance, quantity, finish and spot sizing packets plus
the orderbook component registry were consulted. Catalogue seed-candidates.json
has no reference-address seeds. The assets packet
RE-004-node115-spot-quantity-event-replay recovers analogous logic at 0x2d301b0;
this packet independently validates 0x5a124d0 and supplies the missing orderbook
Rust API. No prior packet or shared registry is changed.

## Reproduce and controls

From /home/user/jobs/4 on the assigned Linux box:

```sh
make doctor verify > work/worker22-doctor-verify.log 2>&1
bash research/work-items/RE-006-i3915-orderbook-rebuild-result-reducer/replay.sh
make verify > work/w22-reducer-final-verify.log 2>&1
```

Replay uses pinned rustc 1.95.0, offline locked Cargo, at most two build jobs,
debug and release profiles, focused existing TWAP regressions, rustfmt and
diff checks. Tool versions, source/lock/manifest hashes and revisions are in
validation.json. static.json is original compact raw disassembly output;
checks.log is the original focused test output. controls.json records separately
compiled reconstructed-source controls; their full failure output is under work/.

Four new tests cover 2,401 u128-reference fold boundary combinations, empty,
single/multiple rows, mismatched keys, aggregate-only validation, overflow
diagnostic ordering, state saturation, 256 encoded errors (four index wraps),
nonnegative error words and non-success tags. Eight in-memory instruction
mutations bypass digest/FDE checking and fail the selected contract. Seven
compiled Rust mutations fail the unchanged tests; unmodified source passes.
No captured code is executed or emulated.

The controller initially could not create a local heredoc temporary file
(no space left on device); retrying the single-command ./run form succeeded,
without local writes or cleanup. Static checking initially assumed every direct
call had an FDE; the unwind PLT call is now explicitly recorded as a PLT target,
without claiming its body. No target or test failures were bypassed.

## Gaps and next step

No compiler-produced raw equality comparison; raw/normalized Rust identity is
unmeasured, with no masked-byte credit. Helper bodies, native row construction,
tree/ring lookup ABI, diagnostic nonreturn/unwind behavior, error formatting,
allocation, event contents and removal closure remain external. Diagnostics
must return normally for the modeled continuations. Rust tests execute only
independently authored code; finite boundary checks are not native equivalence.
Existing engine behavior is unchanged. No full suite or catalogue success is
claimed here; the coordinator owns those checks.

Next: map the matcher adapter's 0xa0-byte result to these 0x288-byte rows and
recover units before connecting the reducer to TwapEngine.
