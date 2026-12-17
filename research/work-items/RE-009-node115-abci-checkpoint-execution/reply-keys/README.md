# RE-009 #3923 • Optional key in normal apply-block replies

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6d960a5c7bc348aabd01a7a7d7ddd5826cf268c9. The test alone failed
with E0609 on 9d3d8090c07c4a2f917f0c0b1bd55335d88df662 (before.log).
The crate was unchanged between these revisions.

## Evidence

Which failures preserve the inline address? Follow the [batch runner](../../RE-009-node115-abci-batch-runner/README.md)
and [preflight](../../RE-017-abci-preflight-result-115/README.md) at ELF virtual
addresses in static.log. At 0x58675a7 the checked row's +0x20 supplies the
tag tested at 0x586760c. Equality with 0x1a2 saves 16+4 bytes at +0x23
and +0x33 and sets the low byte of stack +4. Other tags clear it at
0x58676f0. A refused group clears it again at 0x58676bd after selecting
0xc6. The handler reads those same inline offsets relative to its status
argument (+3 and +0x13). Both handler return paths join at 0x586781f
without replacing the flag, including the 0xf error path at 0x58677f9.
Stack +0x90/+0xa0 flows through +0x10/+0x20 to +0x70/+0x80.
The stores at 0x586751e through 0x5867535 put presence at reply +0x28
and the payload at +0x29 through +0x3c. The 72-to-64 byte projection
at 0x5961350 retains this range.

GroupResult.reply_keys models that optional value in execution order.
The test distinguishes membership failure, prior error, inner 0xc6,
success via descriptor, failed precheck and bypass. An all-zero inline
key remains present on inner failure. Absent payload bytes are opaque.
No identity claim, masks, native execution or gate changes. Reply text
and restoration of original index order remain open.

## Reproduction

From the repository root, static.log contains selected instructions
with symbol annotations omitted. Use each contiguous range shown, for
example the full row loop can be inspected with the following commands.

```sh
b=artifacts/node/115/hl-node
sha256sum "$b"
objdump -d -Mintel -w --start-address=0x5867480 --stop-address=0x586799e "$b"
objdump -d -Mintel -w --start-address=0x5b3206c --stop-address=0x5b32071 "$b"
objdump -d -Mintel -w --start-address=0x54848f9 --stop-address=0x548492b "$b"
objdump -d -Mintel -w --start-address=0x5961350 --stop-address=0x5961384 "$b"
cargo +stable test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test action_execution reply_keys
cargo +stable test --locked --offline --manifest-path src/node115-abci/Cargo.toml
```

after.log contains tool versions, focused output with checkout prefix
removed and summed crate results. The host LZ4 test is ignored by default.
