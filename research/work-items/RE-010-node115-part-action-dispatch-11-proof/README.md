# RE-010 #3924 · Quantity ownership at the #115 action reply boundary

Worker part-action-dispatch-11, component action-dispatch. Does the filled order
reply formatter retain its original buffer when a negative quantity rounds to
zero? Base and reference checkout `b7afab26968638c5f50e58fd5f8796fe725a398a`.
Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked ELF VAs. Independent Rust change in
`src/action-dispatch/src/reply.rs`. The order status reply uses the serde
quantity callback for totalSz and avgPx. This extends the
[order reply traces](../RE-010-node115-order-cancel-replies/README.md)
and [bignum tests](../RE-010-node115-quantity-text-bignum/README.md)
to the returned capacity consumed by the enclosing writer.

## Observations

`trace.log` records FDE hashes, decoded calls resolved via RELATIVE slots,
selected instructions and allocator requests. The verifier parses .eh_frame,
decodes both complete ranges and checks local branch destinations against
instruction starts. At 0x57cdd05 the writer calls through 0x64e5bd8 into
0x44a61d0. After trimming, the length-four branch compares bytes 2d 30 2e 30
at 0x44a625f. On equality, bf 03 00 00 00 at 0x44a6268 requests three bytes.
The helper writes 30 2e 30 and stores capacity 3 at 0x44a6281
(`48 c7 03 03 00 00 00`), pointer at +8 and length 3 at +16. It frees the
old buffer at 0x44a62a3. After 0x50a3510 the writer loads the first word at
0x57cdd56 and passes it to the free at 0x57cdd65.

The twelve rows in vectors.tsv contain binary64 bits, quoted text and final
free size. Both signs cover zero, smallest subnormal, smallest normal and
three consecutive magnitudes straddling half a unit at ten decimal places.
Four negative inputs produce frees of 16 then 3. The other eight free only
16 after resizing from 8. Changing just the capacity immediate at 0x44a6284
from 3 to 4 in the interpreter's instruction view leaves length and payload
intact and trips the sized free check. No artifact files are modified.

## Inference and limits

The observed lifetime corresponds to returning a newly owned "0.0".
Removing the sign in place kept capacity 16 on the base. The Rust test
compares String capacity and serde_json output with the writer traces.
This is a toolchain-specific allocation observation. JSON bytes are unchanged.
The interpreter in tools/x86_115.py follows the writer with an empty 128-byte
output buffer and models allocation, resizing, sized release and libc memory
operations. Allocator internals, Rust machine code identity, unwind paths,
and arbitrary values remain unproved. No normalization or registerable byte
window. Next check the writer's growth paths with a nearly full destination.

## Evidence

Change types: non-ui

Test results: Linux x86_64, Python 3.12.3, Capstone 5.0.7 x86-64 Intel syntax,
rustc 1.95.0 (59807616e), LLVM 22.1.2. From the checkout root run

```sh
p=research/work-items/RE-010-node115-part-action-dispatch-11-proof
make doctor
make verify
python3 -B "$p/verify.py" >work/ad11-replay.log
diff -u "$p/trace.log" work/ad11-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check src/action-dispatch/tests/quantity_zero.rs
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/action-dispatch/Cargo.toml --test quantity_zero --test quantity_text_bignum --test replies --test order_statuses
```

Proof of change: before.log captures the first test alone added to the base
with the Cargo command above ending at --test quantity_zero. It failed on
negative zero (16 versus 3). after.log contains the four test binaries'
results, 17 passed including both new tests. Dependency warnings omitted.
Use `python3 -B "$p/verify.py" --emit` to regenerate vectors.tsv.

Runtime logs: before.log, after.log and trace.log are compact offline results.
No captured executable was run.

## Preserved input for earlier replays

The original [src/action-dispatch/src/reply.rs](reply.rs-before.txt) is preserved byte for byte for the
4 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.
