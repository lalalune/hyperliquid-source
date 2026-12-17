# RE-009 #3910 storage | Recursive release from both selector paths

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9cfc28b10e8241a84836f4d202be4453f76ad0dc. Independent MIT Rust in
src/node115-snapshot-selectors/lib.rs, unchanged Cargo.lock.

## Reproduce

Run from repo root with Linux x86-64, Python 3.12, Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0

    d=research/work-items/RE-009-node115-explicit-snapshot-singleton
    for v in recursive-drop payload-arrays recursive-release; do python3 $d/$v/verify.py; done
    for mode in '' --release; do cargo test --offline --locked $mode --manifest-path src/node115-snapshot-selectors/Cargo.toml; done

## Evidence

Change types: non-ui
Proof of change: payload-arrays left each inner field as an event.
The driver now delegates OutputEffects::discard_field to the common Rust
dispatcher. finish_selector reaches it both before output through retained
cleanup and after output through wrapped ring arrays. Unknown helper VAs
are rejected without reads. Synthetic memory is indexed by opaque tokens.
Test results: offline-log.txt contains source and trace hashes, opt 0/3
repeat library builds, 436 worker traces per build including 62 with both
paths, and seven XOR controls on displacements and scaling. regression.txt
records Cargo, the earlier 3000 traces and full compiler comparison.
Runtime logs: offline-log.txt. No captured execution.

Frozen ELF VA bytes and all fourteen caller edges in sibling
recursive-drop/instructions.txt and results.json. Recheck entire FDE
[0x230af10,0x230b039) by hash. Normal path ends at +0xb6 or tail transfer
+0xa2. The oracle reads decoded memory offsets and arithmetic operands.
Size words at +0 and +24 gate pointer reads and slot 0x64df4a0 calls.
Pointer and length at +56/+64 precede recursive descent at +0x60 in
168-byte steps. Capacity at +48 is read after children and scales the
release size, even for an empty reserved vector. The +72 block is last.

## Limits

Deterministic subset of payload rows with mode 1 and nonwrapping roots,
zero to two children through depth three, empty and extreme size tokens.
Only valid acyclic bounded trees are modeled. No allocator execution,
unwind semantics, new masks, registration or gate. The previous compiled
placement belongs to the separate object probe. Next trace the insert
result cleanup at 0x22f9a90 and 0x22fa360 before retained traversal.
