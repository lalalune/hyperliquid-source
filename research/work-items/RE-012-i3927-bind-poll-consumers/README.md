# RE-012 #3927 · Standalone listener poll consumers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All reads are static. The probe only retains function addresses. No captured
program or built listener is run, and the experiment opens no socket.

Can the two standalone polls be explained by one listener with the wildcard
IP and requested port carried into its first poll, and by retaining direct
Rust callers instead of taking the poll's address?

| Function | Bytes | Instructions | Calls | LSDA sites |
| --- | ---: | ---: | ---: | ---: |
| A 0x2a64130..0x2a64bd7 | 2727 | 544 | 53 | 32 |
| B 0x2b905a0..0x2b91042 | 2722 | 542 | 52 | 31 |
| Object with poll address taken | 2735 | 543 | 52 | 31 |
| Object with two direct consumers | 2732 | 542 | 52 | 31 |

The two objects are from a single Linux Rust 1.95.0 release ThinLTO workspace
in different compilation steps. Taking the addresses of two ordinary poll
consumers in [roots.rs](roots.rs) instead of the poll itself removes the
three-byte return move (`mov rax, rcx` at +0x99b in linuxwild).
Subtracting its length from subsequent offsets aligns all 88 relocation
descriptors and 31 unwind records between the two objects. The verifier
checks this offset change without modifying either object. The resulting body retains B's 542 mnemonics in
order, the same destinations by instruction ordinal for its 79 direct jumps
and the same ordinal boundaries, landing pads and action values for all 31
LSDA sites. The stack frame is 0xf8. Both node polls and both objects have
the outer tag at +0x195, port at +0x194, zero dword at +0x190, inner resume
tags at +0x188, +0xca, +0x158, +0x150 and descriptor word 11 at +0x38.

[records.json](records.json) separately enumerates the 18 residual
instructions in B. At +0x89f the node keeps the 64-bit driver value in
r14 and spills the 32-bit descriptor to rsp+0x6c. The probe at +0x8a4
spills the driver to rsp+0x90 and keeps the descriptor in r14d. At +0x730
these choices reverse the store/reload order and account for five bytes.
The other five are in the 0x89f group. The other residuals address shifted
stack slots. The 357 identical instructions, 88 unplaced relocation
instructions and 79 direct jumps are categories for diagnosis only.
The target bodies have different extents, so no aligned byte comparison,
relocation qualification, registry change or gate credit is proposed.
A also requires a separate call and landing-pad investigation.

## Source assumptions

This extends [the previous diagnostic](../RE-012-node115-listen-bind/bind-closure/).
The added wildcard method keeps the original bind API intact. A debug
assertion checks that the generated address uses the supplied wildcard.
This is one model for the zero dword. The descriptor word's semantics remain
unknown. The retry message borrows the attempt count and formats the owned
reason within the expression, before constructing the error. Exporting
Tokio's private bind_addr only in the disposable probe affects inlining.
The compiler warns that the inline attribute on an exported function is
ignored. These are diagnostic choices, not claims of original source.
Indirect edges, operand destinations, jump tables and helper bodies are
not qualified here.

## Reproduction

Use Linux x86-64 Rust 1.95.0 and the repository Python test dependencies.
The build needs a populated Cargo cache, make, a C toolchain and the
repository vendor trees. The temporary workspace substitutes four matching
versions from the repository and uses the existing Tokio inline experiment
with the private helper exported. The source patch merges the registry and vendored
copies of anyhow 1.0.86. The rebuild checks this one duplicate and
requires the other package names and versions to remain unchanged.
The final link is disabled. Rebuild both
models and check the existing records from the repository root:

```sh
p=research/work-items/RE-012-i3927-bind-poll-consumers
python3 -B "$p/rebuild.py"
python3 -B "$p/verify.py"
python3 -B -m unittest discover -s tests -p test_node115_bind_poll_consumers.py -v
```
