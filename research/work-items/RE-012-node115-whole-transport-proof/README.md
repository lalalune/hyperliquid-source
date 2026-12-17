# RE-012 #3911 | #115 owned lock dispatch from the ABCI callback

Linux x86-64, base b7afab26968638c5f50e58fd5f8796fe725a398a.
Static ELF target artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Registration candidate

Transport lock wrapper 0x4e47900..0x4e47c9f, first-party Rust reconstruction,
placed.bin offset 0, 927 bytes. The source is owned.rs appended to the MIT
RE-012-i3911-rwlock-maybe-block-in-place library in a temporary build.
The new instance replaces one filler instantiation to keep seven ThinLTO
instances. No captured code is linked. The original packet remains unchanged.

The compiler produces 194 instructions, 915/927 raw equal after placement,
907/907 equal outside five four-byte R_X86_64_PLT32 fields (addend -4)
at +0x39, +0x17d, +0x29c, +0x36f and +0x37c. These remain zero in
placed.bin. The verifier checks each decoded destination separately. They
are observed bindings, without independent predictions of instance addresses.
The compiler exception table matches all 92 bytes at 0x37d9dc without masks.
The FDE at 0x1303cc8 gives the start, length and LSDA via the zPLR CIE.
See offline.log for hashes, placement values, CFG results and corruptions.

## Evidence

Change types: non-ui

Test results: Run from the repository root on Linux AMD64 with rustc 1.95.0,
Capstone 5.0.7 and pyelftools 0.32. The first offline Cargo attempt lacked
Tokio. The locked fetch below populated the public dependency cache. Subsequent
builds use offline mode with two jobs. The driver is compiled only.

```sh
p=research/work-items/RE-012-node115-whole-transport-proof
d=research/work-items/RE-012-i3911-rwlock-maybe-block-in-place
# Only on an empty cache
cargo +1.95.0 fetch --locked --manifest-path "$d/Cargo.toml"
bash "$p/build.sh" >work/whole-replay.log
diff -u "$p/offline.log" work/whole-replay.log
python3 -B "$p/scope.py" >work/whole-scope.log
diff -u "$p/scope.log" work/whole-scope.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The mapped inventory marked this FDE unregistered.
The existing five borrowed-capture instances use line 125. This owned
instance references the unique relocated net_utils/src/rw_lock.rs:130:37
record at 0x649ee50 on both worker paths. The other 27 placements reuse
the disjoint foundation 0x4e45a30 role map, including the x86-64 initial-exec
to local-exec TLS relaxation for r12. The role sequence follows this
compiler object's relocation order. This is a targeted comparison after
disassembly, with no claim of blind discovery.

Runtime logs: offline.log records the static comparison and three rejected
one-bit mutations in a branch and two masked call operands. scope.log is
the base catalogue snapshot and will change upon registration.

## Observations and interpretation

Following the prior RE-017 ABCI callback lead, 0x5a34f0d passes output
rsp+0xc0, capture rsp+0x40 and mode 1. The mode-zero edge bypasses
scheduler 0x5aa3e60 and reaches worker 0x4f152a0 at 0x4e47a7c.
The other edge can also reach the worker at 0x4e47b9b. Both paths move
88 bytes and use capture +0x58 for the lock (inner +0x130), +0x60 for
a pointer to 16 bytes. The two cleanup calls to 0x4e51960 share a nested
drop target 0x5b0c670 with the worker. The outer drop advances by 24 bytes,
the nested one by 112. These strides motivate the vector layout witness.
The synthetic destructor makes unwinding possible. Its sentinel, payload
fields, worker stub and seven-word return type are modeling choices outside
the identity claim. Only the wrapper is compared. No callback execution
or exact Rust type recovery is inferred.

Earlier trials with eight instances inlined scheduler work (1,396 bytes).
Seven with a byte-vector payload gave 855 bytes and incorrect capture order.
Tuple destructuring gave 828 bytes. Neither is credited. The successful
build captures the lock first and explicitly moves the owned payload.

## Scope and open dependencies

The mapped 192-row hypothesis includes mixed-strength leads. Joining exact
extents and target hashes yields 91 raw and 64 partial transport comparisons,
three partial serialization overlaps, seven extent mismatches (26,899 bytes)
and 27 without exact windows (33,386 bytes) before this candidate. This
differs from the 176 transport windows across the catalogue. Neither set
establishes a denominator. Independent caller, Location, control flow and
cleanup evidence support this particular inclusion. Foundation scheduler
and outer drop plus ABCI nested drop already have raw comparisons. Their
bytes are excluded here. Worker 0x4f152a0 (2,613 bytes) and downstream
0x4fcac10 have no registered starts. Their internals, other indirect edges,
remaining TCP and lock mismatches, and whole-module ownership and relocation
closure remain open. No gate or registry change.
