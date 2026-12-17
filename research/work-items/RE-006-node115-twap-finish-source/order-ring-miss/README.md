# RE-006 #3915 Preserve empty TWAP users on failed removal

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 47384e044d1e871d3d6a42386060ec5234a9f04c. Change types: non-ui.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0 (59807616e)

```sh
q=research/work-items/RE-006-node115-twap-finish-source/order-ring-miss
python3 "$q/check.py" | diff - "$q/trace.log"
rustc -O --test "$q/search.rs" -o /tmp/ordtest3915
/tmp/ordtest3915
cargo test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml
```

Runtime logs: before.log uses the last command plus --test twap_take with
only tests/twap_take.rs added to the base. after.log covers all 22 passing
orderbook tests with src/twap.rs fixed, using the existing lockfile. Checkout
prefix redacted. split.log records the independently compiled search test.
No captured execution.

## Evidence and implementation

Proof of change: advance can create an empty user on a missing order. A
subsequent cancel previously erased that user, changing even the next
advance result. The logical take now requires a successful removal before
checking emptiness or deleting metadata. Tests include a repeated miss,
neighbors, first and last removal, unsigned extrema and lazy queue cleanup.

The RE-006-twap-finish-115 packet stubbed order removal. trace.log follows
the two actual calls on the precheck-passed path. Addresses are ELF VAs
with file offsets VA minus 0x1000. All five FDEs are checked. The two
take and two removal bodies are decoded completely with selected witnesses.

| Take | Order removal | Search call | Missing sentinel store | User cleanup call |
|---|---|---|---|---|
|0x5a10250|0x4ddfa30|0x4ddfa6b|0x4ddfa76|0x5a10508|
|0x5a10560|0x4dde450|0x4dde48b|0x4dde496|0x5a10818|

On the ring arm search returns EAX=1 for a miss, including length zero.
Removal writes 2 to output +0x22 and jumps to its epilogue. Take passes
rsp+0x28 and tests rsp+0x4a. Equality returns tag 1 and error 0xd4 before
the length test at take +0x22b. The success arm can call the move helper
0x580c850 and decrement length before take checks for zero.

## Results and limits

Propose one rust-alloc dependency registration, VecDeque binary_search_by
[0x57f36b0,0x57f37cb). Two fresh rustc -O -Ccodegen-units=16 rlib builds
of MIT search.rs match 283/283 bytes directly, no masks, relocations or
calls. The output includes the compiler section, raw hex and target decode.
The model uses an unsigned id followed by 104 opaque bytes. No claim about
the payload type. A borrowed key captured by reference in an exploratory
build added an indirection. Capturing a local id directly reproduces the
single load through RSI.

Test results: 283 single-bit corruptions and 42 instruction replacements
rejected. The independent linear scan checks 17 lengths, 16 head positions
and 35 keys (9520 searches). The logical engine still uses maps and assumes
consistent active metadata. Precheck outcomes, tree removal, physical shift,
drop and status emission remain outside this fix. No gate requested.
Next compare the wrapped 112-byte movement helper at 0x580c850.
