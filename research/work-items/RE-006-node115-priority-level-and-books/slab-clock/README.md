# RE-006 #3915 · Order construction time and priority insertion time

Orderbook, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `cf33dc5d85fcd344b794b6f4ab36408e9b50d2f4`, retested over
`1f7beab5301eaa5a825b8b93bb3ae68945436837`. Extends
[expiry](../expiry/README.md) at `6aa9641d2258a13f8efd9417b5cbe9c941cdef00`
and [window-init](../window-init/README.md) at
`95704244b9a86f406068d7232b6d70d0fb5a995b`.

## Observations

[static.log](static.log) records ELF VAs, with stack offsets relative to
each frame after its prologue. All four E8/E9 candidates targeting 0x23ebea0
in .text decode as direct calls. Each passes the context in R9. The order
pointer in RDX carries a qword at +0x98 built from context +0x60/64/68.

| Call | Context reads | Result to order |
| --- | --- | --- |
| 0x23e27a2 | R9 saved +0x48, R12 at 0x23e1c1d or 0x23e1d1b, read 0x23e1f0b | 0x23e1fbe overwrites +0x950, inside +0x8b8. Copy 0xb8 to +0x190. +0x228 via RDI to +0x428 relative to +0x390. Optional allocations preserve RDI via R12 and +0xb0. |
| 0x23e3ec7, 0x23e42c7 | R14 at 0x23e3d57 and 0x23e4157 | 182 identical conversion bytes, RCX to +0xc8 relative to +0x30. Both clear ECX before calling. |
| 0x23ea90b | R15 at 0x23ea4a8, R12D/EBP/R9D, allocation saves seconds/nanos at +0x40/+0x20 | 0x23ea7ec writes RDX to +0x348 relative to +0x2b0. Can forward priority tag/value from +0x50/+0x54 at 0x23ea8da..0x23ea8e3. |

At 0x23ebec5 the first +0x98 read feeds a separate copy at +0xca0.
The resting path uses RDX via R12 to RBX at 0x23ebf52, restored via
+0x10 on the allocating branch. At 0x23ede37..0x23ede4a memcpy copies
0xe0 bytes from RBX to +0x150. Tag 1 passes that pointer to 0x2a82220,
whose observed accesses use +0xc8, +0xb8 and +0xa0. On success a second
copy takes 0xb8 bytes to +0x7b0. Thus the timestamp moves through +0x1e8
and +0x848. The [replayed tail](../caller-times/offline.log) shows
0x23ee0b9 moving its low qword to +0x988, or +0xb8 within +0x8d0.
Both splices pass 0x110 bytes via +0x410 to 0x23cd2d0. RSI becomes R15.
The append and vacant-slot copies at 0x23cd507 and 0x23cd5a6 retain the
qword. Cursor expiry reads it at 0x23ff0e5 and again on subsequent slots
at 0x23ff395, advancing via next links when due.

The later read at 0x23ee127 takes 12 bytes from the same context field.
After the price sign guard at 0x23ee233, expiry consumes this snapshot at
0x23ee8fd before either splice. Only priority appends the snapshot via
0x23eea73..0x23eeaba. The 32-byte ring retains packed words at +0x10,
+0x14 and +0x18 until consumption or reset. The ring can outlive its key
after cancellation, as traced in [expiry](../expiry/README.md).

## Interpretation and implementation

The builder and ring reader at 0x23fec71 agree on signed year (shift 13),
ordinal (shift 4, mask 511), 400-year correction for nonpositive years,
Gregorian days minus 719163, then 86400 seconds/day. Both multiply seconds
by 1000, add floor(nanos / 1000000) via 0x431bde83 >> 50 and clamp the
signed result at zero. This validates reuse of the existing mid-market
builder's time_millis for the logical ring projection. The order retains
its earlier epoch milliseconds. Equality requires an unchanged clock.

PriorityLevelQueue::insert_resting_at in src/node115-orderbook/src/priority_level.rs
accepts a selected level, prepared order, later PackedTime and explicit
window seconds. It guards the price before mutation and uses one projection
for expiry and ring append. Tests in tests/priority_expiry.rs separate the
samples synthetically, exercise ordinary and priority insertion one ns before
and exactly at expiry, and check that rejected prices preserve priority.

## Offline replay

From repository root after make doctor verify and make index fde-index.
Python 3.12.3 and GNU binutils 2.42. FDEs bound decoding only. Selected
instructions retain bytes, omitting symbol suffixes and trailing whitespace.
No masks. [Before](before.log) has 36 passing tests and the new call's
compile failure before implementation. [After](after.log) has the negative
control and 38 passing tests with stable Cargo/rustc 1.97.1, debug profile.
Logs select hashes, diagnostic and result lines. The lockfile is unchanged.

```bash
set -e
d=research/work-items/RE-006-node115-priority-level-and-books/slab-clock
w=work/clock3915
mkdir -p "$w"
python3 "$d/trace.py" > "$w/static.log"
cmp "$w/static.log" "$d/static.log"
python3 "$d/../caller-times/check.py" > "$w/replay"
cmp "$w/replay" "$d/../caller-times/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +stable test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml
```

Control in a disposable checkout, replacing the later sample with the
order timestamp. Observed exit 101, ring 1350 instead of 1399. Restore
the source before the full run.

```bash
p=src/node115-orderbook/src/priority_level.rs
cp "$p" "$w/good"
sed 's/let now_ms = time_millis(now);/let now_ms = order.timestamp;/' "$w/good" > "$p"
rc=0
cargo +stable test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml --test priority_expiry insertion_expires || rc=$?
cp "$w/good" "$p"
test "$rc" = 101
```

Static scope only. No proof of clock mutation between samples, indirect
caller coverage, exhaustive alias/helper closure, physical ring layout in
Rust, target execution, compiled identity or gate change. Book matching
still lacks the priority inputs. Next trace the owner of the optional
+0x50 tag at the 0x23ea90b call before integrating that path.
