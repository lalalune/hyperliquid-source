# RE-001 #3906 · Packed milliseconds at gas_auction_restart

Foundation worker 08, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6cf2b2153981f34de32287dd889f42f70ecd5729`. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: [RE-014](../RE-014-packed-millis-115/) ended at 0x4230818.
[Timed dispatch](../RE-001-node115-foundation-bucket-run/) covered the helper.
The new restart module in src/node115-packed-millis/restart.rs connects both
to the asset lookup and the caller's result and state stores. The crate
has no external dependencies.
Cargo uses packed_millis.rs to re-export the original lib.rs conversion.
An initial inline edit failed make verify because RE-014 pins lib.rs.
Its bytes and the older manifest are preserved. The original input_only_driver.rs
exercises convert alone. The new driver links the release library and
receives only inputs. tests/adversarial.rs adds a three-call regression.

Test results: 5 crate tests passed, 347/347 differential rows matched,
including every u8 precision, pre-epoch clamp, 999999/1000000 ns,
2^32-1/2^32 ms, equal and reversed buckets, both division widths and
checked product overflow. Corrupt index equal to length on an equal bucket
took 0x423090e and Rust panicked on indexing. In-memory instruction changes
to setae, clear offset +65 and jo produced 42, 291 and 286 mismatches.
No captured process ran. Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0.

Runtime logs: [offline.log](offline.log) contains raw disassembly excerpts,
FDE hashes, sample inputs and results, the full Rust output hash and controls.
From the repository root run

```sh
p=research/work-items/RE-001-node115-part-foundation-08-proof
make doctor
make verify
CARGO_TARGET_DIR="$PWD/work/f08target" cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-packed-millis/Cargo.toml
python3 "$p/replay.py" > work/f08.log
cmp work/f08.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

The ELF unwind header and corresponding FDE records give
[0x42306f0,0x423091b) and [0x422cff0,0x422d41f). Every direct jump
lands on a decoded instruction inside its own interval. The call at
0x4230891 passes the 19 bytes at 0x7bac52 through the record addressed
by RDI. At 0x422d001 the helper loads byte 32, produced by unsigned
seta at 0x4230862 after the quotient comparison with the prior bucket.
A zero bypasses the callback. Normal return copies R14D to EAX at
0x422d38c. The caller tests AL and writes tag 2 at output+16 on a skip.

With input tag 1 the bounds branch at 0x423071e precedes even the date
loads. Byte 73 of a 344-byte record selects a binary64 divisor at
0x7cab68. Repeated multiplication by ten reproduces the scale in these
tests, including the rounded entry at index 25. The scaled value survives
on the stack across dispatch. The four pointers passed through RSI refer
to state offsets 40, 0, 32 and 56. The helper conditionally writes the
product or default to +40 and clears the tag at +0 on advance. Even when
the product overflows, the caller copies the original five bytes at +64
to +69 and output+8, clearing only byte +64 in the original slot.
Output+0 gets the saved RDX. Output+16 gets the original presence flag
and +24 carries the precomputed binary64 when present.

## Method and limits

replay.py uses the RE-014 read-only ELF view and instruction evaluator
for 0x4230772..0x4230818. It interprets the surrounding decoded operations
on synthetic records from 0x4230704, following the actual branches,
RIP-relative data, and helper callback. It assumes the saved arguments,
normal ABI preservation, and the timed helper's normal flag return
(including the spill at 0x422d1f5 and restores at 0x422d2ef/0x422d3cc).
Clock calls, observer internals, prologues, epilogues and panic handling
are outside the model. Only live SSE lanes matter. For tag 0 the native
stack payload at output+24 is unspecified and replay substitutes the
driver sentinel there. The ignored amount under an absent tag is compared
as zero. Other output bytes include untouched sentinel checks.

Names, logical Option types, precision slice and token are inferred.
Only tags 0/1, nonzero periods, disjoint storage and ordinary binary64
rounding are modeled. Raw dates and precision extremes need not occur
in valid state. This is a behavioral candidate for the 555-byte caller.
No compiler byte identity, new registerable bytes, ABI equivalence,
observer effects, linked node or gate change is claimed.
