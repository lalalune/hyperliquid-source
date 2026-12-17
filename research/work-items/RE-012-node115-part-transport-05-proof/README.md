# RE-012 #3911 TCP compression workspace on node #115

Linux x86-64 transport, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `0950eb3690130d187e3066a11819e5fa925b8080`. Which buffers does the
sender request, what happens on null and when is the dictionary released?

## Observations

See offline.log for original ELF VAs, bytes, Capstone x86-64 operands,
GNU readelf FDEs, tool versions and RIP-relative calls through
R_X86_64_RELATIVE slots. The indexed 4755-byte sender at
0x2b7a290..0x2b7b523 decodes to 914 instructions. Only selected paths
were traced. The existing catalogue entry node115-fp-greeting-write-2b7a290
already refers to this FDE. No new registration or byte credit requested.

* At 0x2b7a38f..0x2b7a3ac the first call via 0x64df598 targets
  0x6355900 with (1,q+24), q from the reciprocal product in
  RE-012-tcp-compression-plan-115. Null branches to 0x2b7a930 and
  forwards (1,saved size) through 0x64df498 to 0x141e264. Otherwise
  the low input dword is stored at the returned pointer and the sink
  starts four bytes later with capacity q+20 and position zero.
* The unsigned branch at 0x2b7a3df splits at 65535. The same allocation
  target takes (1,8192) or (1,16384). On null the distinct blocks at
  0x2b7a98e and 0x2b7a995 set EDI to 2 or 4. Both use R14 as RSI
  at 0x2b7a99a and call 0x141e264. Both error call sites lead to UD2
  if they return.
* The calls at 0x2b7a433 and 0x2b7a562 receive the sink and scratch
  pointer slots. Each saves RAX/RDX, reloads the scratch pointer and
  size and joins at 0x2b7a57b. The call to 0x635de30 precedes the
  tag comparison at 0x2b7a583 even on codec error.

## Interpretation and limits

The error pairs fit (alignment, bytes) for byte output and 4096-entry
u16/u32 dictionaries. The success-path allocation call itself always
has EDI=1. The new independent MIT Rust function passes logical layout to
the callback. It requires exact-size initialized storage and a codec
capturing the same input. Callers should supply zeroed tables as in
net-utils. Allocation internals and zeroing were not proved here.
The release interpretation follows the pointer and size reuse and the
prior resize-ownership packet. Rust drops owners on logical error.
No native unwind cleanup, allocator ABI or panic behavior is claimed.

The dependency-free no_std lib previously exposed sizing and finish_buffer.
The std probe covers arithmetic and finish only. The contract, node115,
report and resize tests leave pre-codec acquisition open. The new encode
test covers two allocation failures, codec failure and successful shrink
on each side of the split. The implementation is a standalone src/workspace.rs module
compiled directly by tests/encode.rs against the public API. It is not
exported by lib.rs. An initial inherent method attempt failed make verify
because the prior packet pins lib.rs (initial-verify.log). The original
file is restored. before.log records that initial API experiment on base
and its two missing symbols. The final free function uses a separate
EncodeError and needs no change to the crate API. The separate net-utils caller still uses its own codec storage.
A next step is to compare its real dictionary initialization with the
allocator body. No target execution, normalization, compiler identity,
network I/O or gate changes.

## Evidence

Change types: non-ui
Test results: 10 crate tests passed on the packet tree. Base lacks the workspace module.
Proof of change: verify.py compares four compiled Rust failure tuples against decoded arguments. Changing the copied immediate at 0x2b7a996 from 4 to 2 breaks only the 65535 scratch case.
Runtime logs: before.log, tests.log and offline.log. Static target and offline Rust only.

Run at repository root with Python, pyelftools, Capstone, GNU binutils
and Rust 1.95.0. The historical failed prototype is excluded from replay.

```sh
p=research/work-items/RE-012-node115-part-transport-05-proof
c=src/node115-tcp-compression-plan
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/t05-target"
cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml"
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
