# RE-012 #3927 · Fresh gossip descriptor ownership

Node-runtime Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 4eb101229b88af371f69ea43a662e73ff30392ce.
Independent MIT Rust src/node115-peer-queue/connect.rs, unchanged lockfile.

Change types: non-ui

Proof of change: [First connect](../first-connect/README.md) ended at
the IPv4 argument. FirstPoll::handoff now requests simulated return values
in import order and projects the next registration or error conversion input.
No OS resource, network, captured execution or runtime state is used.

## Evidence

The complete 0x475b2e0..0x475b3ef FDE is decoded, with five import
relocations. For the prior zero tag the socket arguments are 2, 0x80801
and 0. The sign branch at 0x475b30b goes straight to errno packing
without close. Nonnegative fd reaches connect. Its nonnegative result
skips errno entirely. A negative result saves the full errno in EAX and
builds (errno bits << 32) | 2 in RDI. At 0x475b3a7 only EAX equal to
115 reaches 0x475b210. There the low two bits equal 2, so subtracting
2 gives zero and the unsigned branch goes directly to the epilogue.
This preserves the fd. Every other connect error stores the packed
word before calling close once and ignores that return.

The caller at 0x2b7860b tests the low tag byte. Zero passes the fd
from stack+0xac into +0xb8, sets +0xbc to zero and passes +0x90
to 0x2b13800. Dispatch table 0x6044f4 entry zero selects 0x2b13826.
The fd at +0x28 moves to stack+4, whose address and EDX=3 reach
0x5cf24b0. Register names this inferred request, conditional on successful
context lookup. See [linked body](../../RE-002-node115-tokio-connect-mio-link/README.md)
for independent prior placement.

On tag one the packed word reaches R13. On this fresh path the prior
0x2b783c4 and 0x2b783fe stores left +0x68 zero and +0xc8 equal to 2.
Thus 0x2b78572 skips cleanup of an old error, 0x2b78599 takes the
exhausted arm, and nonzero R13 survives ordinary 0x2a9e630 return to
become RDI at 0x2b786dc. No assertion about the converted error.

## Results and reproduction

Test results: 26 tests in each profile, formatting and strict Clippy passed.
Each comparison includes 6,500 scripted rows, including repeated prefixes
when a later input is unused. 2,600 socket failures, 1,554 close paths,
6 in-progress handoffs and 2,340 direct handoffs agreed. The matrix includes
signed extremes and 0x10073 to distinguish full from truncated errno.
Out-of-contract inputs check machine predicates only. All 30 operand
mutations rejected. First-connect replay changed only the recorded source
hash, preserved in first-connect.diff alongside the historical result.

Runtime logs: offline.log includes tools, four FDE hashes, VA disassembly
(text file offset VA minus 4096, data identity), and raw sample traces.
S, C, E, X, R and F encode socket, connect, errno, close, registration
and error respectively with little-endian numeric payloads. test.log
excludes timings. No masks or compiler identity claim. Normal returns only,
excluding unwind, IPv6, registration results and subsequent polls.
No registration of matched windows or gate requested.

Run at this revision from repository root

~~~sh
p=research/work-items/RE-012-node115-peer-response-queue
q=$p/connect-ownership
python3 -B "$q/check.py" | sed 's/ *$//' | diff - "$q/offline.log"
bash "$p/draw/test.sh" | diff - "$q/test.log"
cargo clippy --offline --locked --all-targets --manifest-path src/node115-peer-queue/Cargo.toml -- -D warnings
python3 -B "$p/first-connect/check.py" | sed 's/ *$//' | diff -U0 "$p/first-connect/offline.log" - | sed -n '/^[-+]connect.rs /p' | diff - "$q/first-connect.diff"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Next trace registration failure and pending returns through the nested saved states.
