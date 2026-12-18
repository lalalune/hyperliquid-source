# RE-001 / #11360 / #3929: owned initial-greeting encoder

Target exclusively Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: transport/serialization. Independent MIT Rust and offline evidence.
Base: `1f0f5564caf627047973d7736eff1c40ec380767`.

New bounded result: an independently compiled **complete wrapper** for
`0x232b9b0..0x232ba98`, with differential checks of ownership transfer,
helper-error forwarding, allocation refusal and exceptional cleanup.
It is still **unmatched**: the full Rust body and target both have 232 bytes,
but 27 bytes outside relocation fields differ, all within initialization
at offsets 43..74. No byte identity, numerical credit or gate change is requested.

## Why this target

The earlier greeting-send packet established the child writer `0x2cd8270`
and successful serialization. Worker 7's prior growth packet targeted that
child, not this wrapper. Neither is repeated here. The current registry and
packet search found no complete compiler comparison for `0x232b9b0`.
The nearby `0x58235d0` was rejected after discovering a successful unregistered
comparison in RE-005-node115-resolve-serialization-58235d0-proof.

Only new files in this packet are modified. No registered source, manifest
input, existing evidence or shared implementation is changed. Dependencies
are the three hash-pinned MIT Python readers in inputs.json, installed
Capstone/pyelftools, Rust 1.95.0's standard library and the authenticated ELF.
No Cargo graph, registry hashes, historical git objects or downloaded source.

## Observations

Addresses are ELF VAs; extents are half-open. static.json pins complete FDEs
for the wrapper, child and contextual caller, with original body digests and
actual allocator RELATIVE bindings. target.asm contains complete wrapper and
child disassembly, including the cleanup landing pad. Incoming calls are
validated by decoding from the caller's FDE start, not by raw E8 hits alone.

The caller `0x27013e0` identifies this as the outgoing TcpGreeting path in the
existing transport-message-encode and greeting-send evidence. Fresh static
checks bind its calls to this wrapper. The wrapper requests allocation size 3,
stores capacity/pointer/length at encoder +16/+24/+32, stores the two caller
configuration words at +0/+8, and passes a reference to the input reference
to `0x2cd8270`. A child result whose low dword is 8 transfers the buffer and
returns qword tag 8. Other defined child tags forward all 32 error bytes before
freeing a nonzero-capacity buffer. Capacity zero skips release. Allocation
refusal passes alignment 1 and size 3 to the diverging failure boundary.
The cleanup landing pad at `0x232ba76` frees the current nonempty buffer and
forwards the exception to `_Unwind_Resume`.

## Independent implementation and comparison

candidate.rs implements the ownership wrapper with a three-word Buffer,
two-word Config and eight opaque error variants. Drop calls an explicitly
non-unwinding release boundary. The local writer trampoline is an **opaque
helper boundary**, not a reconstructed child implementation. The test driver
provides independently authored allocator and writer behavior; it does not
link or execute target bytes. The standard success projection writes the two
input bytes followed by zero. No authentication, keys or signing is involved.

replay.py runs actual target instructions through tools/x86_115.py. Normal
rows interpret the real child too; capacity 3 avoids growth. Allocation and
release are synthetic callbacks. Error rows inject each of the eight defined
error tags and a nonuniform 24-byte payload at the child-call boundary. They
also exercise changed buffer ownership and capacity-zero cleanup. These are
**conditional wrapper tests**, not claims that this child produces such
errors for valid greetings. OOM stops at the failure boundary. Exceptional
rows manually enter the actual landing pad after removing the interpreter's
pushed return address; the real unwinder/LSDA dispatch is not interpreted.
The compiled Rust counterpart uses an actual host panic and catch_unwind.

The 1,057 rows comprise 1,024 normal rows (all first-byte values, both valid
second bytes, two configuration pairs), 32 injected helper-error/unwind rows,
and one initial allocation refusal. Nonboolean first bytes establish only
wrapper byte preservation, not reachable application greetings. Both opt0
and opt3 compiled Rust outputs match target instruction results, including
ordered allocation/write/free events and forwarded payloads. Four target
instruction mutations and three compiled wrapper mutations change results.
The row-stream digest is frozen and checked. The normal wire format itself
was previously known; the new evidence concerns this wrapper's full behavior.

Two fresh optimized object builds reproduce comparison.json exactly. It
retains every compiler byte, each actual object relocation, and all mismatch
offsets. The comparison excludes only the four-byte fields of the six object
relocations when reporting the **remaining differences**; it does not patch
bytes or claim normalized equality. Calls bind to allocator, direct child,
release twice, allocation-failure and unwind boundaries. These are unresolved
implementation boundaries; the source trampoline is not equated to the native
child. Fresh compiler flags are edition 2021, opt-level 3, overflow-checks=yes,
normal unwinding. This is a sufficient experiment, not recovered build flags.

## Reproduce and evidence

From repository root, no arguments required:

```sh
python3 -B research/work-items/RE-001-i11360-w15n7-greeting-owned-wrapper/replay.py
(cd research/work-items/RE-001-i11360-w15n7-greeting-owned-wrapper && sha256sum -c MANIFEST.sha256)
```

The replay writes scratch builds to fresh temporary subdirectories of work/. It reads artifacts/node/115/hl-node as
data only. No captured binaries, sockets or external services are executed.
Tool versions and failed exploratory checks are in validation.json; offline.log
is raw successful output. path-check.json records two isolated absolute-path
replays with only this packet, the three readers and target copied. Python
checks source bytes and path independence separately from any crate hashing.

make doctor passed with exact_rebuild_ready=false. make reproduce passed.
make verify authenticates #115 but fails on an existing packet's pinned
src/node115-base/src/l1_map.rs digest. That unrelated evidence is untouched.
Full make test is coordinator-owned and was not run. Packet hashes, focused
replays and whitespace validation are checked independently.

Limits: input references must be valid and nonaliasing; undefined discriminants,
allocator internals, child growth, real exception dispatch, helper/data/whole-ELF
identity and successful peer interoperability remain open. The broad #11360
acceptance is unfinished. Next recover the compiler initialization ordering
and close the explicit allocator/child boundaries before proposing wrapper
identity or integration.
