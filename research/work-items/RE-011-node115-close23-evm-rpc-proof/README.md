# RE-011 #3922 · Node #115 async RPC factory placements

Linux AMD64, hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `ef3b0818fe1b3f963df9f7fe05246c92dde32796`. Only this packet changes.

## Evidence

Change types: non-ui

Proof of change: [Verifier](verify.py) independently predicts all seven relocation fields in each of the 15 borrowed async factories from [batch 4](../RE-011-node115-evm-rpc-identity-batch-4/README.md). It also compares the exception tables and checks the cleanup call sites. [Whole-module dispatch](../RE-011-node115-whole-evm-rpc-proof/README.md) previously followed the returned pointers. Here the consuming peer supplies the table placement before the borrowed body is compared.

Runtime logs: [Offline output](offline.log) records object hex, unplaced difference offsets in decimal, ELF relocation symbols, types, signed addends, predicted little-endian fields, helper hashes and exception bytes. Static only.

Test results: Two identical stdout captures with rustc +1.95.0, Python 3, Capstone 5.0.7 and pyelftools. Each callback rejected a flipped opcode bit and one bit in each of seven target fields, 120 rejections. make doctor and make verify passed on the tested base before adding the manifest. Earlier make verify on f9da05f51b failed on src/node115-agent-erase-state/nonce.rs digest drift. make reproduce passed there. Replay at repository root with cached locked batch 4 dependencies and two Cargo jobs.

```sh
p=research/work-items/RE-011-node115-close23-evm-rpc-proof
python3 -B "$p/verify.py" > work/close23-replay.log
diff -u "$p/offline.log" work/close23-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and placement rule

The verifier joins the Rust builder object and node 0x2a05f60 by literal
and call offsets, then follows registration descriptors on both sides.
Among 26 entries, 15 have tag 1 and distinct borrowed callbacks at +40
(also +32). The +24 consuming shim lies outside the tested body.
Its unique RIP-relative LEA into rdx identifies the future table.
The shim's object relocation must reference the same object table as
the borrowed factory. The target layout matches that table's size and
alignment. Its RELATIVE slot zero supplies the cleanup address, bound
through the object's absolute drop relocation. Slot +24 points to a poll FDE.
No prior records.json operand list enters the prediction.

Three hashed foundation comparisons identify allocator, allocation failure
and cleanup panic helpers. Each has a unique RELATIVE GOT slot. memcpy
uses GLOB_DAT and the unwind PLT stub jumps through the named JUMP_SLOT.
For each four-byte field compute S + A - P with A = -4 and P the field
VA. S is the GOT slot for type 9, table for type 2, or direct drop / PLT
entry for type 4. Compare fields separately and every intervening byte
literally. No patching, relaxation or residual masks.

The 15 actual FDE ranges each span 171 bytes. Unplaced equality remains
2,161/2,565. The 105 predictions account for 404 differing bytes within
420 field bytes, yielding 2,565/2,565 under these placements. All 15
36-byte LSDA sections match. In each, [128,144) covers the allocation
error call, landing at +146. The cleanup passes rsp to drop at +152.
Its protected range [149,157) lands at +165 on another unwind.
The normal cleanup resumes unwinding at +160. This supports the inference
that the stack future remains owned through allocation failure.

## Limits and coordinator handoff

Consider these 15 existing node115-i3922-register callback rows for
placement evidence only. Zero additional implementation bytes. The
consuming peer's table reference is a placement witness, not independently
linked here. Poll and drop implementations, proprietary types, helper
internals, complete CFI and final ELF identity remain open.

On the refreshed base docs/PROGRESS.md reports 165 implementation windows
(195,259 bytes) and identity false. Separately, 415 of 432 mapped inventory
ranges have exact catalogue extents including dependencies. The other 17
span 98,114 bytes, including all 15 supplied leads plus 0x2a1fd20 and
0x2a2cb70. These historical leads include shared code and cannot bound
the module. Router 0x2e3cb60, estimateGas poll 0x2d062f0 and forwarder
0x17480e0 still lack full comparisons. No ownership or gate changes.
