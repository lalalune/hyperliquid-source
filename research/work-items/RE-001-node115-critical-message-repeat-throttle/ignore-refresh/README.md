# RE-001 #3906 | When do critical-message ignore rules change?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline cf33dc5d85fcd344b794b6f4ab36408e9b50d2f4.
Rechecked on 57e9c18d1910c6f7a84c7a3d8f0f289b40bc4bbc.
Continues [ignore-match](../ignore-match/) at 5f717fc2798892839565ec62797619b8c587aa2a.
Addresses are linked ELF VAs. Text offsets subtract 0x1000, rodata offsets equal VA.

## Evidence

**The message that triggers a reload has already been matched against the old
rules.** In the [handler](../handler.gnu.txt), 0x1509f76 passes owner +0x50/+0x58
to 0x1507f10. Only a miss (DL zero at 0x150a399) with the saved long result
nonzero (+0xf) continues through 0x150a3fd. A match rearms the selected gate
and exits, restoring a short drain as [previously traced](../downstream/).
Short-only misses also bypass refresh. Among long misses, +0x191 must be zero
and +0x190 nonzero. The [configuration assertion](../../RE-001-node115-crit-msg-state-configure/)
supports the names crash_on_crit and is_production respectively.

After 0x150a577 returns and temporaries are released, RDI is owner +0x30,
preserved via R14 on the 0x150a5bb call edge. At 0x150a5cc the handler calls
0x1549950. The next branch uses a saved input byte, independent of returned AL.
The tracker is shared across keys in this owner. A stream of matches alone
cannot pick up a changed file through this call.

### Two time comparisons

* The [ignore initializer](../../RE-015-alert-tracker-init-115/) sets tracker
  +0x30 to 5.0 and +0x38 to zero on all three selected routes. A **fresh**
  clock call at 0x154996e uses slot 0x64e0990. A zero date admits the first
  check immediately. Otherwise the inlined [cadence](../../RE-012-node115-utc-cadence-order/)
  uses slots 0x64e0f70, 0x64e0f78 and 0x64e0aa0. Signed date then unsigned
  seconds and fraction require previous check + 5 seconds **strictly before**
  now (0x1549a9a..0x1549add). Equality fails. Stores 0x1549ae7 and 0x1549aef
  consume the check before metadata, even if the following operations fail.
* Slot 0x64e0a10 resolves to the [whole-second reader](../../RE-001-node115-foundation-modified-time/)
  at 0x15027d0. The success store at 0x1502881 zeros fractional seconds.
  The comparisons at 0x1549b31..0x1549b49 require a strictly newer value than
  tracker +0x50/+0x54/+0x58. A same-second edit alone cannot trigger a read.

### Normal results relative to tracker base

| Route | Effect |
| --- | --- |
| Metadata tag 1 | 0x1549b1a releases the returned error through an indirect call. Returns false preserving any previous reader error, vector and version. |
| Deadline closed or stamp no newer | 0x1549b4b returns false without reading the file contents. |
| Reader failure | 0x1549b79 calls the same 0x15039e0 as initialization. Overflow in zero minus the first result word isolates signed MIN. Template 0x432625 reaches the diagnostic boundary at 0x1549c29. The old +0x48 error, if present, is released and the new error stored there. Returns false. The unchanged loaded stamp permits retry of that version after the next open deadline. |
| Reader success | 0x1549c68..0x1549d1c walks the old 40-byte rules and 24-byte fragments, releasing nonempty allocations through slot 0x64df4a0. Stores at 0x1549d2a and 0x1549d36 replace all three vector words at +0x18/+0x20/+0x28 from stack +0xa0..+0xb8. Thus pointer and length land exactly at owner +0x50/+0x58. Stores 0x1549d42..0x1549d50 advance the stamp. The prior error is released and cleared, then cache handling precedes AL=1 at 0x1549d84. |

## Rust and limits

`src/node115-base/src/crit_msg.rs` models the per-key rollback and caller
eligibility. The matcher is supplied lazily. The original record method
still models only the initial gates. Ignored distinguishes rearming from
suppression, which increments the counter. Resetting a fixed-interval gate
models clearing its date word. The generic TrackedFile already covers
the check and load transitions. Its reporting value accessor is **not**
implied by the handler's direct pointer/length loads. No tracker wiring,
file decoder, output, unwind, ABI, compiled-byte or gate claim. Next trace
the specialized reader's rule decoding and validation.

## Offline reproduction

From repository root after `make index fde-index`. Python 3.12.3, Capstone
4.0.2 Intel syntax, GNU readelf 2.42, Rust/Cargo +stable 1.97.1, locked
debug tests. Only reconstructed tests run. The file tests use synthetic
temporary files. No captured execution or live diagnostics.

```sh
p=research/work-items/RE-001-node115-critical-message-repeat-throttle
d="$p/ignore-refresh"
w=work/w8refresh
mkdir -p "$w"
export CARGO_TARGET_DIR="$PWD/$w/target"
python3 "$p/ignore-match/verify.py" > "$w/match"
cmp "$w/match" "$p/ignore-match/after.log"
python3 "$d/verify.py" > "$w/trace"
cmp "$w/trace" "$d/static.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node src/node115-base/src/crit_msg.rs
cargo +stable test --offline --locked --manifest-path src/node115-base/Cargo.toml --lib crit_msg::
cargo +stable test --offline --locked --manifest-path src/node115-base/Cargo.toml --test crit_msg_repeat --test file_mod_time
```

[Static output](static.log) includes selected bytes from four fully decoded
FDE ranges, eight relocations, path checks and six rejected single-bit
edits to private instruction copies after authentication. No masks. The
reachability checks follow direct jumps and assume calls return normally.
[Before](before.log) includes the baseline unit run and first error after
adding only the two tests (exit 101). For [control](control.log) omit
`self.pending = count;` from the candidate and rerun the unit command
(exit 101). [After](after.log) retains both successful runs from their
running lines, omitting build and dependency warnings. No Rust 1.95.0
or full repository run here.
