# RE-006 #3915 · Which orders remain eligible for priority insertion?

Linux x86-64 #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Focused base `045e93af25ffe3f858fdbfce8b7abdeff1fa53c4`, suite base
`b0b537615ecffe9a387219994ac2f7977d53b7d4`. Review #11149
`7adac285933c50483f273e3400e0e67514ae64f7` was a lead only.

## Static observations and interpretation

ELF VAs 0x23ee8fd and 0x23cf954 call 0x23fea20. Inspected the complete
unwind interval [0x23fea20,0x23ff508) with GNU objdump -d -Mintel.
Selected bytes in static.log support the following logical projection.

* The first +0x20 cursor gets bounds and vacant-tag 2 checks at 0x23fea43.
  Failure clears the tag then reaches the ring. The occupied +0xb8 word
  gets a saturating deadline at 0x23ff20f. Unsigned below goes to the ring.
  Otherwise +0x10/+0x18 becomes the cursor. The loop at 0x23ff380 repeats
  the checks. After any advance the exit resets both index and ring
  (0x23ff473..0x23ff4a3), including on an invalid successor.
* Both paths multiply by 1000 and call through 0x64e1890. The relocated
  helper adds a signed value just below 0.5 before truncation. Infer
  round to nearest with ties away, finite values saturated to unsigned
  milliseconds and nonfinite results zero (0x23febdd and 0x23ff12b).
  The API takes projected epoch milliseconds for now and timestamps.
  It does not infer time from queue position or decode packed dates.
* At 0x23fed26 the ring time plus delay saturates on carry. Below deadline
  stops scanning. Equality consumes the front before calling 0x2dcd040.
  The compact path decrements length and sets success at 0x2dcd271.
  Only success reaches the first-key loop. Higher priority or equal
  priority with smaller OID drains first (0x23feef6, 0x23fef4f).
  The removed key cannot recur in the map. Its predecessors' ring entries
  remain until due. Cancellation therefore leaves harmless stale entries.

## Offline replay from repository root

Use the existing make doctor verify and make index fde-index outputs.
The worker lacked Rust 1.95 so these are stable 1.97.1 debug tests.
Run the following for static.log, stripping trailing whitespace only.

```bash
b=artifacts/node/115/hl-node
sha256sum "$b" src/node115-orderbook/{Cargo.lock,src/priority_level.rs,tests/priority_expiry.rs}
grep 'Valid signature: artifacts/node/115/' ~/doctor.log
grep '^0x23fea20' work/index/node-115-fde.tsv
objdump -V | head -1
rustc +stable -V
cargo +stable -V
readelf -rW "$b" | grep 64e1890
for a in 4559c0 450e60 459a60 459090 458d58; do
  objdump -s --start-address=0x$a --stop-address=$((0x$a+8)) "$b" | tail -1
done
for pair in 23ee8fd:23ee902 23cf954:23cf959 63efe40:63efe5c 23fea20:23fea66 23fea99:23feaa7 23feb8f:23feb9b 23febd2:23febf3 23fec3b:23fec57 23fed26:23fed84 23feef2:23fef02 23fef41:23fef5b 23fef89:23fef9d 23ff032:23ff045 23ff0e5:23ff107 23ff20f:23ff247 23ff380:23ff3ce 23ff473:23ff4a8 2dcd0e8:2dcd103 2dcd26c:2dcd289; do
  objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b" | grep '^ '
done
```

For before.log place the dedicated test on the focused base and omit
only the new call with the following command in that disposable checkout.

```bash
sed -i '/self.queue.expire_priority/c\        let _ = (now, seconds);' src/node115-orderbook/tests/priority_expiry.rs
```

Run this on each tree with the call present for after.log. Drop the
arguments starting at --test for suite.log. Capture both streams and exit.

```bash
cargo +stable test --offline --locked --quiet --manifest-path src/node115-orderbook/Cargo.toml --test priority_expiry -- --test-threads=1
echo exit=$?
```

Without expiry all four controls failed, including a new bid inserted
at head instead of behind slot 0. With expiry 4/4 passed and the crate
passed 35/35. These are boundary fixtures using explicit times and real
queue operations. No target execution, byte comparison, masks or gate
change. Internal collection representation, date conversion and helper
closure remain open. Next trace the caller time and window sources before
integrating this explicit operation into Book.
