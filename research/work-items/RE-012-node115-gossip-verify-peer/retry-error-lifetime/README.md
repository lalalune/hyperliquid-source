# RE-012 #3927 | When does verify_peer release a failed dial?

Linux x86-64 node #115, node-runtime, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial source `e1f94a8595da64f6a3bf0825cae0a3803d403eec`, rechecked on
`d0bbc0289fe4dbe3cc38b5582dc457c49d9ef3f6` with unchanged node-runtime.

## Evidence

Change types: non-ui

Proof of change: [Selected instructions](static.txt) extend the
[parent poll analysis](../README.md). Addresses and offsets are hexadecimal
ELF VAs and byte offsets. P is the poll input passed at 2ae0454.
The tag-2 dial result puts its second word at P+278 (2b6a3fe).
The delay at 2b6a2d2 can suspend with P+272 = 4, P+368 = 3 and
P+138 = 3. On completion, conditional timer cleanup at 2b6a328 precedes
the indirect call through the word at P+278 (2b6a334..2b6a340), before
the next attempt check at 2b6a34e.

On timeout (45), 2ae04de passes P to 2aa3f90. The call at 2aa3f9b
takes P+70. Its +c8 and +2f8 tests select 3 and 3, then 2a9d148 passes
P+188 to 2aaece0. Here +ea selects 4, the delay arm. After conditional
timer cleanup at 2aaed5c, +f0 selects the same P+278 word for 2aaed72.
The dial arm (3) bypasses this call. I infer the two indirect calls
release the retained error. The Rust match holds it across the wait so
timer destruction comes first even when the future is dropped.

Test results: [before](before.txt) shows the original loop dropping the
error during the first poll, with four prior tests passing. [After](after.txt)
shows all five passing. The new synthetic test drops a suspended verifier
and separately resumes through the next dial. It checks order and count.
For the negative control use the same tests with the original
`src/node-runtime/src/gossip_rpc/verify.rs` from the initial source.

Runtime logs: The linked files retain test output from the running line
onward. Reproduce from the repository root with the locked component and
the stable tool versions in static.txt. Disassembly omits headers and
symbol annotations. No instruction bytes are masked.

```bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b"
objdump --version | head -1
cargo +stable -V
rustc +stable -V
for range in 2ae0442:2ae04ed 2aa3f90:2aa3fa0 2a9d0a0:2a9d0b7 2a9d138:2a9d14d 2aaece0:2aaed74 2b69e70:2b69e7c 2b69f66:2b69f74 2b6a2c5:2b6a357 2b6a3a4:2b6a405 2b6a4e2:2b6a51f 2b6a95f:2b6a99d; do
  objdump -Mintel -d --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b" | sed -n '/^ /p' | cut -d'<' -f1 | sed 's/[[:space:]]*$//'
done
cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test verify_peer
```

No captured execution, socket I/O, binary comparison or gate claim.
The concrete vtable target, retry diagnostic and exhaustion remain open.
Holding E across suspension can affect Send for callers with non-Send
errors. Next resolve the concrete drop target for this dial error.
