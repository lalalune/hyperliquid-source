# RE-012 · #11361 · Does the synchronized exchangeStatus reply change within a millisecond?

Component `info-api`, request 10. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base `898dd468d26a28d03d3d8bd0a01dc2da3c948a75`. Shared main advanced
to `c4db87ea0eec8e557ab3191dcd55b63777366089` for the validation run.
The four source inputs identified in [trace.txt](trace.txt) were unchanged.
An intervening change to refused_writers concerns borrow/lend.

**Yes, in the static model.** At 2024-02-29 12:34:56.123456789 with a
deadline one nanosecond later, the inferred body is

```json
{"specialStatuses":["time=2024-02-29 12:34:56.123456789 before post_only_until_time=2024-02-29 12:34:56.123456790"],"time":1709210096123}
```

At equality and one nanosecond past, the list becomes `null` while the
number stays 1709210096123. The current `hl-node` expression returns the
null version for all three. Supplying only a replay millisecond loses
the information needed to distinguish them.

## Evidence

- Change types: non-ui
- Test results: [validation.log](validation.log) records the Linux offline build, checks and raw file comparisons. Existing unused import warning in global-constants. Repository-wide checks belong to the coordinator.
- Proof of change: [replies.jsonl](replies.jsonl) retains input clock bytes, synthetic image hashes and the three bodies per case. The integrated expression agrees on 7/15. The packet projection through the source handler agrees on 15/15.
- Runtime logs: [offline command log](validation.log) and [raw VA records](trace.txt). Only the independently built probe ran.

### Observations

The [reader comparison](../RE-012-info-exchange-status-115/README.md)
already established the strict cutoff. The [reply cases](../RE-015-i3921-info-reply-bytes-115/README.md)
supplied prebuilt strings. This increment joins the decoded, compact and
live field evidence to the handler and tests the actual diagnostic text.
All addresses below are linked ELF VAs. The trace gives exclusive unwind
ends and hashes for 22 FDEs, 476 selected instructions, relevant jump
tables, slots, strings and six existing registry bindings. It checks
header entries against PC-relative FDE records and their CIE encoding.
These are bounded observations. No new function boundaries are claimed.

1. The [state reader](../RE-012-i11358-state-file-times/README.md) maps field
   16 via `0x655820` to `0x2fd7f0b`. On success its dword/qword reach
   stack +0xc0/+0x4b8. The missing-field path names `post_only_until_time`
   at `0x2fdded4`. The stores at `0x2fe4ea3/0x2fe4eb1` place 4+8 bytes
   at decoded +0x2774/+0x2778. The materializer at `0x3c2f090..0x3c2f0ab`
   reads the same 12 bytes as 8+4 into compact +0x4294/+0x429c. It also
   copies the 0xba0-byte prefix via memcpy at `0x3c2f00a`.
2. The two serializers pass the Exchange pointer unchanged to the Context
   writer at `0x5480ac7/0x5481a77`. Context identifies height +0x28,
   time +0x60 and prev_time +0x6c. At `0x5481032/0x5481fe2` the serializers
   select +0x4294/+0x4e04 with the same 20-byte key at `0x9296a3` and
   Time writer `0x5676bd0`. This identifies corresponding fields in
   distinct layouts. A direct compact-to-live copy remains unproved.
3. The overlapping comparisons at `0x27446e0` select 10 at `0x2744aec`.
   The type constructor references `exchangeStatus` at `0x273db81`.
   Arm `0x29764a8` reaches polls `0x297e1b0`, `0x2978900` via vtable
   slots +24. Wrapper `0x29d8a30` calls `0x2a42a60`. The fast guard
   increments +0x6a8 by 16 via cmpxchg. Both calls at `0x2a42b62/0x2a42c80`
   use the pointer from +0xb00. The result reaches stack +0x10/+0x20
   before the common -16 xadd at `0x2a42db6`. Selected normal paths
   copy both 16-byte halves back at `0x2a42f74/0x2a42f78`.
4. Reader `0x2b7c760` compares signed date, then unsigned seconds and
   nanoseconds. Only a strict earlier clock sets length 1. Its template
   at `0x445eaa` uses the same formatter twice. `0x3d5c9cb` passes a
   space where checkpoint text uses T at `0x5307581`. Both use the
   same date/time formatter slots. Both reader branches clamp milliseconds
   at zero and store at +24. Ready tag 13 at `0x2975051` selects reply
   slot 11, `0x2f00ec1` → `0x2eff8a0` → `0x2f06da0`. The signed-minimum
   vector niche writes null at `0x2ebff78`. Otherwise `0x2ebff91` calls the
   list writer. The second key takes the +24 word.

## Implementation and comparison

[verify.py](verify.py) builds synthetic decoded field slices at height 41,
copies just the relevant prefix and deadline into an otherwise synthetic
0x42c8 compact image, and supplies adjacent valid decoys. The independent
live view receives the same logical clocks. The Python expectation uses
checked target field displacements, literal pieces, calendar arithmetic
and the observed reciprocal shift. Date/time spelling and unsigned JSON
are inferred from the selected instructions and earlier comparisons.
The live view is a static model. No captured instructions ran.

[probe.rs](probe.rs) reads the compact image using the repository clock
reader, checks both dates and fractions and renders the diagnostic using
the existing Rust display implementation. It submits the raw request to
`InfoApiServer::handle_post` in `src/info-api/src/handler.rs`. For the
baseline it calls the same writer as `src/hl-node/src/http_server.rs`
with None and the identical millisecond input. The verifier checks this
expression and the replay clock accessor in engine.rs against source.
The full NodeEngine and HTTP listener were excluded. Only source status
200 was tested. Comparisons use exact body bytes without normalization.

All eight active intervals diverged on the baseline. All seven remaining
cases agreed. The cases cover equality, fractional widths, a leap second,
a signed date, pre-epoch clamp and day/year boundaries. Six local admission
controls refused stale height, inconsistent flags, absent deadline, invalid
seconds, invalid nanoseconds and a short image. These refusals say nothing
about native HTTP errors. Three valid neighboring clock substitutions
changed the body. Inclusive cutoff, unsigned date, early millisecond
truncation and a T separator changed 2, 1, 2 and 8 modeled results.

## Reproduce

From repository root, Linux x86-64, GNU readelf 2.47, Python 3.14.10,
Capstone 5.0.7, rustc and Cargo 1.95.0. Cargo.lock uses local dependencies
only. Use the default development profile, one job and no network.

```sh
set -eu
p=research/work-items/RE-012-node115-i11361-pair-a
s=work/i11361-pair-a
mkdir -p "$s"
export TMPDIR="$PWD/$s" CARGO_HOME="$PWD/$s/cargo-home"
export CARGO_TARGET_DIR="$PWD/$s/target" CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=1.95.0 LC_ALL=C
sha256sum artifacts/node/115/hl-node
rustfmt --edition 2024 --check "$p/probe.rs"
cargo build --offline --locked -j1 --manifest-path "$p/Cargo.toml"
python3 -B "$p/verify.py"
cmp "$s/trace.txt" "$p/trace.txt"
cmp "$s/replies.jsonl" "$p/replies.jsonl"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

No live synchronized capture, import, full replay, HTTP traffic, concurrent
read test or direct target response. No two-build comparison, linked
helper or unwind closure, registerable byte window or gate change.
Next trace the publication of the wide state at reader +0xb00 across a
block boundary to establish whether its height and both clocks advance
together before integrating the projection.
