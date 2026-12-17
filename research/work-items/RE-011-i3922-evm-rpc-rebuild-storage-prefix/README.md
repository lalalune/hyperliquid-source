# RE-011 #3922: constructor-derived storage prefix at the read adapter

Component: evm-rpc. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `836d9a2cc` (earlier worker commits remain unchanged).

## Result and scope

The selected constructor-to-reader layout connects the storage prefix to
`Es`: the third 0x908-byte wrapper carries its prefix at +0x20, which is
**2 × 0x908 + 0x20 = 0x1230**, the descriptor offset selected by the read
adapter. Previously the storage-key packet treated `Es` examples as conditional
because it had not connected construction to that offset. This packet supplies
that connection for the tag-1 checkpoint-wrapper path, under normal helper
returns and preservation of the constructed state until the read.

The independently authored `candidate.rs::evm_state_storage_key` supplies the
corresponding fixed 54-byte key: `Es`, 20 address bytes, then four source-order
slot limbs reversed and each emitted big-endian. It reuses the established
suffix implementation. It is a packet-local candidate: an existing evidence manifest pins the crate
source digest, so integrating the addition would invalidate immutable prior
evidence (`RE-011-node115-storage-key-suffix/MANIFEST.sha256`). The attempted crate edit failed `make verify` for that reason and
was restored; no manifest exception was made. This safe
logical projection neither reproduces native allocation nor claims native ABI
or machine-code identity. No integration, acceptance gate or registry changes.

## Prior work and distinct question

The storage [router callers](../RE-009-node115-db-router-callers/README.md)
already established kind 28 and the tag-1 wrapper's copies. The
[router schema](../RE-009-node115-db-hub-routing-and-abci-schema/README.md)
already established the 29 prefix entries, and
[storage read](../RE-011-storage-read-115/README.md) established +0x1230 and the
suffix. These are credited inputs, not new discoveries. The new result joins
the construction, moves, and reader coordinates and validates an explicitly
specialized Rust key builder. The prior storage body/unwind packets remain
unchanged; their extent and LSDA mismatches are not resolved by this work.
The catalogue assigns this existing crate to evm-rpc; seed records contain no
inferred address seeds. Latest-main overlap was checked before committing.

## Original observations

All coordinates are original ELF VAs, ends exclusive. `observations.json`
contains FDE/CIE-owner identities, full owner hashes, 728 selected raw bytes,
instruction text, the prefix RELATIVE relocation and the memcpy dynamic symbol.
Seven complete FDEs are decoded to validate the selected instruction boundaries;
this does not claim their complete semantics. The proof uses these handoffs:

- `0x38c28a6` supplies kind 28; `0x38c28ae` calls `0x3d4d000` with output
  at stack +0x930. Its prefix table is `0x6479df0`; entry 28 at `0x6479ed0`
  has `R_X86_64_RELATIVE` addend `0x7bd525`, whose two bytes are `4573`.
- The router loads the table by kind, allocates two bytes, copies one word,
  builds a capacity/pointer/length descriptor, and moves it to output +0x20.
  Both shard masks exclude bit 28; the selected branch sets shard byte 2.
  Neighbor kinds 26/27 resolve to `Ea`/`Ec` and serve as namespace controls.
- `0x38c28c8` passes that route to `0x3c28210` with output stack +0x28.
  On input tag 1 the wrapper copies 0xf8 route bytes and 0x810 checkpoint
  bytes, total 0x908. The subsequent move at `0x38c2919` copies it to
  stack +0x1b40; group base is +0x930, hence wrapper offset 0x1210.
- `0x38c292d` invokes the logging helper. Its selected argument reads copy
  three hash ranges at group +0xf8/+0xa00/+0x1308, excluding the route
  descriptors. `0x38c2947` copies the 0x1b20-byte group to its return slot.
- The storage reader saves its supplied state pointer in r14, adds 0x1230
  at `0x43c8a26`, and passes it to `0x3d48700`. The latter preserves rsi
  through the call to `0x3d47d20`, whose prefix loads are at +8 and +0x10.
  All four selected memcpy references resolve through GOT `0x64df508`.

Assumptions: normal allocator/copy/helper returns, standard memcpy semantics,
valid memory, and this constructed state reaching the reader without descriptor
replacement. The constructor output is not traced through every startup/store
or lifetime path. The wrapper's fallback behavior, lazy initialization, backend
lookup, helper unwind behavior and response serialization remain outside this
proof. No universal assertion about every runtime prefix is made.

## Replay and validation

From repository root, offline on Linux x86-64 with rustc 1.95.0,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33:

```sh
make doctor verify > work/worker44-doctor-verify.log 2>&1
make reproduce > work/worker44-storage-prefix-reproduce.log 2>&1
python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-storage-prefix/replay.py
cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/node115-storage-key-builder/Cargo.toml
```

Normal replay does not modify tracked files. Two sequential Rust test builds
write only ignored work/ and must be identical. Only authored Rust tests run;
no captured target execution or emulation occurs. `--write` explicitly refreshes
the static observations when authoring. Assertions must remain enabled.

62 operand facts are checked independently of stored hashes. Each has a changed
instruction control; eight additional controls alter the kind, table, relocation
entry, prefix, route offset, wrapper size, group offset or reader offset. All
70 must reject with outer artifact/snapshot checks bypassed. Five Rust tests
pass: three existing suffix tests plus 258 full-key fixtures with zero/max/every
single-bit slot, wrong namespace checks, and a nonuniform address/limb test.
The fixtures are static consequences, not observations of target execution.
`verification.txt` retains actual command results. Full suite and catalogue
checks remain coordinator-owned. There is no raw or normalized target-byte
comparison for the new Rust helper and no added function coverage denominator.

Next question: trace the constructed state through its holders into the RPC
read context and cover fallback wrapper construction before making a lifetime-
wide prefix invariant or replacing dynamic-prefix call sites.
