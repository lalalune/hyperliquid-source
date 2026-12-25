# RE-010 #3924 claimRewards post-write flush

Action-dispatch, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At e132fe8d2c5215860e273c433247e1c4cdf84bd4 the post callback could
obtain a buffer but had no implementation of the drain. Independent MIT
Rust LedgerBackend::post_flush in src/node115-claim-rewards/writer.rs
connects the lazy opener to the flush, including partial write failure.

## Reproduce

Linux x86-64, GNU readelf 2.42, rustc 1.95.0 with crate lockfile, Python
and Capstone versions in static.log. Run from project root. Only independent
Rust runs. No real files are opened by the simulated writer.

~~~sh
set -eo pipefail
c=src/node115-claim-rewards
d=research/work-items/RE-010-node115-claim-rewards-source
for mode in '' --release; do cargo test --locked --offline --manifest-path $c/Cargo.toml $mode; done
python3 -B $d/verify.py | diff $d/verification.json -
for x in immediate-writer writer-rotation rolling-ledger backend-prepare lazy-buffer post-flush; do
  python3 -B $d/$x/replay.py | diff $d/$x/static.log -
done
for x in . backend-prepare lazy-buffer post-flush; do sha256sum -c $d/$x/MANIFEST.sha256; done
~~~

## Evidence

Raw ELF VAs, FDE hashes, instructions and dynamic relocations in static.log.
At 0x4e3c716 the caller obtains the buffer and passes it to 0x1533e80.
A nonzero return is passed to 0x14c4d00 and both paths join at 0x4e3c737.
Thus the projected post callback discards write errors. The complete FDE
[0x1533e80,0x1533fda) reads length at +16 and skips empty writes. It sets
+24 around write(fd at +28, pointer at +8 plus sent, length minus sent).
Positive counts advance r14. Zero selects 0x63fd680. A return of -1 reads
errno and compares it with 4 at 0x1533f1e. Equality retries after error
disposal, otherwise the error survives. On every normal exit with progress,
0x1533f46 subtracts r14 and clears length. Any remaining suffix moves via
memmove to the start and the new length is installed. The flag is inferred
to mark a write in progress.

## Results and limitations

tests.log records offline tests with paths stripped. The replay follows
decoded branch targets over lengths 0 through 8 and every four-response
script of full, single, zero, interrupted and failed writes, defaulting to
full afterwards. Both builds matched all 5625 call-offset and suffix traces.
Changing retry errno broke 2420 cases. Losing the suffix on error and
retrying zero each broke 1567. The callback assumes valid Linux write
counts and no unwinding. Error representation, cleanup, panic paths,
real I/O, object layout and compiled identity remain open. No masks,
registration or gate proposed. Next resolve submission before the post
callback inside 0x50e24f0.
