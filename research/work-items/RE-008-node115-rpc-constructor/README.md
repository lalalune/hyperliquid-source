# RE-008 #3926 · Can the RPC store constructor explain both normal and unwind ownership?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base aa193c41c4, checked again at 8faabd0d99. Static evidence only.
All addresses are ELF VAs. The complete constructor FDE
[0x4faf560, 0x4faf9c0) is **unmatched**. No aligned bytes or gate change.

## Evidence

The calls at 0x2af1989 and 0x2cbd05e use RELATIVE slot 0x64e7488.
Two Location arguments at 0x649fa38 and 0x649fa50 identify
node/src/consensus/rpc.rs lines 101 and 102. See the earlier
[constructor and dispatch study](../RE-001-node115-rpc-store-update-dispatch/README.md)
for the full native disassembly and [FIFO evidence](../RE-010-node115-rpc-store-fifo/README.md)
for the transaction and block indices.

[rpc.rs](rpc.rs) now builds both indices, wraps the two returned 808-byte
values in Arc allocations, constructs a counted Tokio unbounded channel,
clones the store handles, boxes the async worker and passes it through a
Once check to a launch boundary. The two rings and map witnesses start
empty. Both limits are 100000. The mode bytes differ, 1 then 0. The
channel takes "rpc update" and 5000, which the model retains on the
sender. The 136-byte worker's vtable at 0x649fa68 points to drop
0x4f35760 and poll 0x4faf9c0. Its receiver occupies the first 32 bytes,
then store handles at +32 and +40, owner at +48, 60.0 at +56, a zero
word at +64 and initial state zero at +128. The returned 56 bytes hold
the two original handles and the 40-byte sender.

The new comparison connects the constructor's failure paths to that
same Rust ownership model. In particular the landing pad at 0x4faf8f6
drops a pinned trait object if Once unwinds. A launch unwind instead
enters 0x4faf910 and skips that drop. Both continue with the sender
then the pair of stores, skipping separate release of the transferred
owner. A channel unwind enters 0x4faf915, sets the flag in bpl and
releases the pair **and** the owner. A worker allocation failure uses
the worker destructor on stack storage at 0x4faf932. The earlier store
allocation pads call 0x4f30d40 and 0x4f31640. These are static unwind
relationships. Whether allocation failure can actually unwind is open.

## Implementation and comparison

The MIT probe adapts [worker drop](../RE-008-node115-rpc-worker-drop/README.md),
[shared store layouts and allocator](../RE-008-node115-rpc-store-cleanup/README.md)
and [channel construction](../RE-008-i3926-rpc-update-5ab72c0/README.md).
[up.rs](up.rs) provides distinct shared types. The message payloads,
counter, owner, tail storage, gate type and original ABI are hypotheses.
The two store wrappers, launch, initialization, tail operations and
update processing have explicit external boundaries. Additional drop
users and a second boxed job are compiler context only.

Two independent builds of the complete Rust STT_FUNC give 1127 bytes
against 1120. [bodies.bin](bodies.bin) preserves the unmodified compiler
body. No shared byte masks, padding or truncation. One new comparison,
zero raw-equal, zero relocation-qualified and one extent mismatch.
[census.json](census.json) records the changes at instruction granularity,
both body hashes, raw frame and LSDA bytes, symbol names and endpoints.
[offline.log](offline.log) records the replay.

* Both decodes contain 202 instructions. [census.py](census.py) checks
  the 19 direct branches by instruction index and each of the 40
  PC32, PLT32 or GOTPCREL fields as a four-byte compiler relocation
  with addend -4 against an independently decoded target destination.
  This checks the proposed correspondence. It cannot establish that
  every external callee implements the model.
* The diagnostic pairs r14 with r15 over the live ranges, maps the
  local stack slots individually and checks three reordered groups
  at zero-based indices 44–46, 79–82 and 91–96. At 122–123 the probe
  reloads the spilled store pair as a vector and writes it to the
  result. The target uses two register stores, saving one byte.
  The Once closure pointer at rsp+0xa0 instead of rsp+0x18 adds three
  bytes each at indices 146 and 150. These account for all seven
  bytes of length difference. The instruction comparison is diagnostic,
  without byte identity credit.
* All 19 LSDA ranges, landing pads and actions agree by instruction
  index. The frame program differs at the epilogue advance, 0x313
  against 0x312. CIE, personality, frame linkage and exact exception
  metadata identity are open.
* Four previously registered helpers from this same object reproduce
  their entire FDEs after applying S + A - P to actual relocation fields.
  The pinned job drop at 0x15dacd0, box release at 0x15e7680, worker
  drop at 0x4f35760 and store pair at 0x4f33710 give 89/99, 39/43,
  253/321 and 83/103 raw, respectively. No duplicate registrations.
  The two ArcInner bodies, sender, receiver, channel, worker poll,
  store and launch wrappers differ here. Deeper helpers, Once methods,
  source Location identities in the model, data placement and integrated
  ELF identity remain open.
* Compiling with the second mode set to true changes just source byte
  310. Changing 5000 to 4999 changes just byte 466. Both fail the
  instruction comparison. A shifted start, truncation, extension and
  160 single-bit endpoint mutations also fail their respective checks.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 and LLVM 22.1.2. [build.sh](build.sh)
checks the net-utils lock, uses offline dependencies, upstream O0,
downstream O3 with checked overflow and four codegen units. Only
objects are requested for the probe. The ThinLTO option does not imply
an integrated link. No captured code is executed.

```sh
set -eu
p=research/work-items/RE-008-node115-rpc-constructor
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/rpc-ctor-first
bash "$p/build.sh" work/rpc-ctor-second
python3 -B "$p/census.py" work/rpc-ctor-first work/rpc-ctor-second >work/rpc-ctor.log
cmp "$p/offline.log" work/rpc-ctor.log
objdump -d -Mintel --start-address=0x4faf560 --stop-address=0x4faf9c0 artifacts/node/115/hl-node
```

Next test whether keeping the Once helper in the upstream launch crate
and returning the store handles from a separate builder retains both
handles in registers across launch.
