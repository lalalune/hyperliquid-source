# RE-011 #3917 · part-bridge-03 · withdrawal registry

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested source based on ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf.
Boat sync reported missing Git parents and refused a merge. The available
origin/main b7afab26968638c5f50e58fd5f8796fe725a398a had identical crate
and tools/x86_115.py trees to the base. No upstream freshness claim.

## Scope and prior result

The no_std crate uses core and alloc without external Cargo dependencies.
lib and handoff project request inputs, pair/ring/slots model storage,
stake/quorum project voting weight, reply and tracker handle continuations.
The RE-005 bridge-request-abi-layout/withdrawal-contract-lookup packet
compared a logical map against a Python scan and excluded native trees.
The new registry.rs follows detached node images with a caller-supplied
resolver. It shares tracker.rs contract key selection with the logical map.
It exposes the raw 21-byte result before the caller unwraps it.

## Target observations

The replay hashes the ELF, reads actual .eh_frame extents and resolves
the indirect call at 0x4526eec through relocation 0x64e1060. The caller
tests the first byte and branches on zero to 0x45270af. Inside the
589-byte 0x154ad50 FDE the replay starts after lock acquisition at
0x154ad81 and stops before release at 0x154af6e. RBX denotes output,
CL selects the network and RDX:RSI holds the unsigned 128-bit query.
Only the root and height global reads are supplied alongside synthetic
memory and register inputs. The interpreter steps original instructions
and checks visited instruction lengths against Capstone 5.0.7.

Outer count +0x112 and byte keys +0x114 lead to descriptors +8 with
stride 24 or children +0x120. Inner count +0x196 governs 16-byte keys.
Two borrow chains decide unsigned order. The advance at 0x154ae78
puts the first value at +0xb8. Child edges start at +0x1a0. Both
descents decrement height and branch on borrow. Equality can return
at an internal node. The two success stores copy 4 and 16 bytes,
then set tag 1. Both miss exits clear just the tag.

## Evidence

Change types: non-ui
Test results: 19 tests per profile on Linux AMD64, rustc 1.95.0. Both probe builds matched 146 hits and 397 misses across 80 instruction addresses.
Proof of change: 543 complete 21-byte target replies per build, no masks. The 22nd byte per record is a Rust adapter status. Three extra records check Rust rejection only.
Runtime logs: [offline.log](offline.log) and [cargo.log](cargo.log) contain static replay and offline Cargo summaries.

Run from the root with Python 3 and Capstone installed.

```sh
make doctor
make verify
d=src/node115-bridge-request-abi
p=research/work-items/RE-011-node115-part-bridge-03-proof
cargo +1.95.0 test --locked --offline -j2 --manifest-path "$d/Cargo.toml"
cargo +1.95.0 test --release --locked --offline -j2 --manifest-path "$d/Cargo.toml"
python3 "$p/verify.py" > work/part-bridge-03.log
diff -u "$p/offline.log" work/part-bridge-03.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Synthetic trees have 11 separators and 12 five-row leaves. All networks
share one inner image for testing. Clearing each selected descriptor
individually distinguishes competing slots. Cases include all 256 network
bytes, four formatted requests, both unsigned extremes, adjacent keys
around limb carry, null roots and one flipped stored high-limb bit.
The probe independently rejects inner count 12, missing child storage
and height 64 without changing the destination. Those checks are Rust
guards. Sorted unique keys, stable images and initialized fields are
assumptions. No validation of unrelated branches, allocation, loading,
locking, signing, runtime behavior or compiler identity. No new byte
registration or gate. The four listed leads had no covering window in
the available origin/main catalogue. 0x154ad50 remains a partial
semantic result.
