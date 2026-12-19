# RE-008 #3928 · What gets dropped on the vote tracker decoder exits?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Reference 8601f56194. Static analysis only.

## Evidence

The [state decoder](../RE-008-alt-state-type-decoders/) at
0x30bf1b0..0x30c11a8 calls 0x3009d40 at 0x30c1033, 0x30c1070 and
0x30c1087. The 8184-byte caller rebuilds from the locked harness
and all three relocations refer to the same local destructor for
Result of ValidatorL1VoteTracker and rmp_serde::decode::Error.

In the callee's 275-byte FDE [0x3009d40,0x3009e53), negation overflows
for the high bit alone. That arm initializes an owning tree iterator
and calls 0x393e830. The next comparison selects high bit plus one.
All other values take the ring path at 0x3009dd1. It calls 0x458d960
before checking the saved capacity. Both normal and exceptional release
multiply capacity by 0x130. The LSDA covers +0x91..+0x99 with a cleanup
at +0xf0. It releases through 0x64df4a0 and resumes through 0x63f0a50.

In the error arm the byte at +8 indexes a seven-entry signed relative
table at 0x656824. The rebuilt table resolves to the same local labels.

| Tag | VA | Observed operation |
| --- | --- | --- |
| 0, 1 | 0x3009d81 | add 16 to the argument and tail-call 0x3025e80 |
| 2, 3, 4 | 0x3009e26 | return |
| 5, 6 | 0x3009deb | release buffer at +24 for nonzero capacity at +16 |
| 7 through 255 | 0x3009e26 | unsigned above-six branch to return |

The names are inferred from the concrete tracker type and
[decoder error enum](../../../src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs).
The first two arms drop I/O errors and tags 5 and 6 own strings.
The last range describes control flow only and says nothing about
which invalid Rust discriminants are constructible.

## Implementation and comparison

The full decoder build already gets the right length. Its cleanup
loads the I/O error word at +16 (`48 8b 7f 10`). #115 instead passes
its address (`48 83 c7 10`). This leaves offsets 66 and 67 unequal
after placement even with the caller matching. At 0x3025e88 the
callee dereferences rdi and masks the low two bits of the word.
The probe reproduces its first 22 bytes including this dereference. [probe.rs](probe.rs)
instantiates the same Result from the same two rlibs in a separate
crate, retaining the error destructor as a function pointer along with
the map cleanup users. It reproduces the address form. The tested
configuration is a code generation witness. Original crate boundaries
and flags remain unknown.

[census.json](census.json) saves both objects' code and fields and the
unwind records. Two builds of the probe agree, 249/275 positions raw
and 247/247 outside seven four-byte fields. One PC32 binds the table,
four PLT32 bind three helpers and unwind, and two GOTPCREL bind sized
release (RELATIVE to 0x635de30). Addends are -4 throughout. Placement
matches all 275 bytes without masking. Only this FDE matches outside
the fields. The verifier checks CFI and the 20-byte LSDA, the personality
slot, the unwind PLT and its JUMP_SLOT. It rejects a shifted or truncated
body, an opcode flip, each shifted destination and each mutated table arm.

The same build matches 0x393e830..0x393e8d6 including nine fields and
unwind. The tree code uses strides 176 for the action key and 128 for
the tracker value, consistent with 304 for the pair. The I/O destructor
is 173 versus 209 bytes and the ring drop is 129 versus 406. This leaves
their complete bodies open in this build. The [vote map comparison](../RE-001-node115-alt-vote-maps/)
uses a layout model for the value. Here the actual decoder types
give the same tree step and bind the two value drops at 0x393e886
and 0x393e8b0 to 0x38fb430. The body at that destination remains open. No vtable field in this body.
Only the Result drop gets a rust-core window. No additional caller,
tree, allocator, linked image or identity credit. Next compare the
ring's per-slice cleanup at 0x458d960.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, binutils 2.42 and rustc 1.95.0 (59807616e). Use two fresh output
directories. The harness builds offline with its state Cargo.lock. The
probe uses the [pending-step allocator](../RE-008-staking-pending-step-3d6b810/allocator.rs),
opt-level 3, checked overflow, two CGUs, PIC, v0 mangling, ThinLTO,
import limit 50 and inline threshold 200. Only object files are read.

```sh
p=research/work-items/RE-008-staking-tracker-result-drop-3009d40
h=research/work-items/RE-008-alt-state-type-decoders
for d in work/tracker-a work/tracker-b; do
  bash "$h/build.sh" state "$d" --features full,vote-rows,io-drop-ref
done
python3 -B "$p/census.py" work/tracker-a work/tracker-b >work/tracker.log
cmp "$p/offline.log" work/tracker.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3009d40 --stop-address=0x3009e53 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3025e80 --stop-address=0x3025f51 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x393e830 --stop-address=0x393e8d6 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x30bf1b0 --stop-address=0x30c11a8 artifacts/node/115/hl-node
```

Use `--write` after the two directories to regenerate the comparison.
The existing state decoder registrar takes `--packet "$p" --register`.
