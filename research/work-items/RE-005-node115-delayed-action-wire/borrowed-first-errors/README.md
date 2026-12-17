# RE-005 #3912 Borrowed delayed envelope errors

Component action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 24ea81a0de780f9c680035f3bc99285814d5c3d8. Independent MIT Rust.

## Reproduce

Run from root with Python assertions enabled and offline Rust dependencies
available. Run
`bash research/work-items/RE-005-node115-delayed-action-wire/borrowed-first-errors/test.sh`.
tests.log records toolchain, input hashes and results with checkout root
removed. before.log uses the same new test on the base via
`cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml --test borrowed_delayed`.

## Evidence

Change types: non-ui. Runtime logs: target.log is static x86 model output.
It includes raw bytes for ELF VA [0x2755900,0x2755c4a), exact FDE ranges
and body hashes for the caller and nine callees. No captured execution.
At +11 in the borrowed serializer the mode selects map (0x2755934)
or array (0x2755966). Both return a two-word result by pointer, tested
against 2 at 0x275593e or 0x2755970. The id repeats this choice at
0x2755a57/0x2755a6b. Key calls 0x275598c, 0x27559e0 and 0x2755a34
return in RAX/RDX. These five stops in map mode and two in array mode
were invisible to the inline callback. At 0x27559fb the child receives
record+16 and the same serializer. The last call at 0x2755c23 owns
the broadcaster key and variant.

Proof of change: src/action-wire/src/user/msgpack.rs now exposes
try_append_borrowed and shares field ordering with the inline adapter.
Each stop row records call VA, callee, buffer length including XYZ,
string hex or unsigned argument when applicable and returned error bytes.
The probe reuses inline-writer-errors fixtures and preallocated memory.
It replaces one return per run and checks the complete prefix and error.
Injected errors model parent control flow, not real allocator failures.

## Results and limitations

Test results: tests/borrowed_delayed.rs checks 32/32 complete envelopes
equal across both static paths and Rust, 400/400 borrowed first errors
(112 additional stops over inline) and 32 malformed child controls
rejected before writes by Rust. The low five flag bits select map, hex,
frontend, expiry and address broadcaster. Child is preframed Noop.
No compiled match, normalization, helper closure or gate requested.
Next resolve the broadcaster key and variant handoff at 0x282f570.
