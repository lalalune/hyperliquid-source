# RE-006 #3915 TWAP start through first advance

Orderbook, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 32fc0823a48cc10beaaee218bdd9114e7215bc4d.

## Reproduce

From checkout root with rustc 1.95.0, locked offline inputs, Capstone and
GNU readelf (versions in logs). Only reconstructed code executes.

```sh
a=research/work-items/RE-006-node115-twap-advance-source
python3 "$a/start-tracker/check.py" >work/start-check.log
diff -u "$a/start-tracker/target.log" work/start-check.log
bash "$a/order-storage/test.sh"
sha256sum --strict -c "$a/MANIFEST.sha256"
make verify
make catalogue-check
```

## Evidence

Change types: non-ui
Test results: 11 tracker tests each debug and release, 22 engine tests,
tracker Clippy and format, advance verifier and 6000 reference cases passed.
Runtime logs: after.log records filtered results and source hashes.
before.log uses this revision's engine tests on the base engine via
`cargo test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml --no-fail-fast`.
Four failures. target.log records both complete caller FDEs and 14 rejected
operand mutations plus the prior insertion edge checks. An initial malformed
manifest edit failed verification and was corrected. The shared catalogue
check reported stale README.md on the base.
Proof of change: add_twap used to store counter zero and then queue.
Both ELF VAs 0x5a109ac and 0x5a10c4c store one at stack +0x60, relative
+0x40 to the value passed in RCX to 0x4dd1790 or 0x4dd7800. The preceding
zero vector covers +0x30 and +0x38. The first two vector copies preserve
total and duration at +8 and +16. The parent records at 0x5a14a42 through
0x5a14a6f read this counter, increment it and check filled against total
before duration processing. Thus the first planned index is one. For 60
seconds and size 100 the three targets become 33, 66 and 100. The no-slice
test now fills 70 initially to retain the above-target second step.

The 0x295-byte callers at 0x5a10870 and 0x5a10b10 use input +0x4c
for both due copies, +0x58 for user and +0x38 for ID. The append precedes
heap push 0x4ecb990, user entry and order insertion in straight-line code
after growth. The old order return is ignored. start implements this tracker
suffix, including repeated keys, tested through promotion and rollover.
The live parent manifest was refreshed after replay. Prior lib.rs SHA-256
bdad08a7118927bb40cc6330894e6205f5f01ea4d5643b6a39a2f7f5643dd28d.

Excluded are native ABI, event construction, unwind behavior, validity of
duplicate IDs upstream and full code identity. No registration or gate.
Next isolate the separate event-time conversion from input +0x40.
