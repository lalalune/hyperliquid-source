# RE-010 · Validator status update

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against the captured ELF. The base checkout was
`043140db1f03cf49f10d462436a5f385ad28abb3`. New probe and test code is MIT.
No captured program or linked probe is run.

## Question and observations

Can an independently compiled status handler reproduce all of the function
at `[0x2c143d0,0x2c149a8)`, including the lifetime of the writer's output?
The [previous comparison](../RE-010-node115-validator-dispatch/records.json)
preserves its 1,481-byte candidate. The scope is action 23, wire tag 0x9d,
switch entry 0x2bdafb4 and call at 0x2bdafc4. The associated implementation
is in `src/action-dispatch/src/{selection,accounts}.rs`. The regression is
in `src/action-dispatch/tests/handler_admission.rs`.

After common admission, the handler checks membership at +0xdb8 using
the original caller. On failure it returns 0x2c. At 0x2c148df the destination
is +0x3988. The success path copies a 12-byte clock from +0x60 and 21
bytes from the payload using overlapping reads at 0x2c14901 and 0x2c1490c.
The sender is copied to stack +0x110. At 0x2c1492f the output pointer
designates stack +0x50. The writer at 0x2dbf9f0 is called at 0x2c14944.
The handler ignores this output and returns tag 0xe.

In the writer, 0x2dbfe10..0x2dbfe2f copies 36 bytes to the saved return
buffer on replacement. The other path at 0x2dbfebd writes byte 2 at
return offset 12. Together with the optional address in the action schema
these stores support a previous `Option<Status>`, with a nested
`Option<[u8; 20]>`. The probe in `status.patch` scopes the new row and
sender inside the expression yielding that previous value. It never
constructs malformed Rust enums. The separate dispatch test exercises
the raw copy, including absent, present and invalid tag bytes, successive
overwrites and an alias that must not replace the original identity.

## Comparison and limits

Two separate builds of the locked dependencies produced identical object
sections and relocation tables. Raw equality is 1,441/1,496 bytes.
All 1,436 bytes outside 15 four-byte ELF relocation fields agree. The
verifier checks the linked destinations, including the memcmp slot and
panic data. It rejects a changed destination in each masked field and
six opcode changes. The records include both body hashes and the writer
observations. The hex file contains only the independent compiler output.
The writer is an opaque call in the probe. Its body and the rest of the
linked node remain outside this comparison. No identity gate is advanced.

## Replay

Python 3.14.10 with Capstone 5.0.7, patch, Rust 1.95.0 and offline Cargo
dependencies. The imported compiler driver uses edition 2021, -O,
overflow checks, 16 codegen units, thin LTO, and an external boundary
crate compiled separately. The logs replace the checkout prefix with
`<repo>`. Vendored cfg warnings are retained.

```sh
e=research/work-items/RE-010-node115-validator-status
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
python3 -B research/work-items/RE-010-node115-validator-dispatch/paths.py
for opts in '' '--release'; do
  cargo +1.95.0 test --offline --locked $opts --manifest-path src/action-dispatch/Cargo.toml \
    --test handler_admission validator_status
done
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
