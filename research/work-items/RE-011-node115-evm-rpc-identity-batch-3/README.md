# RE-011 · #3922 · Shared block read at 0x2a0bf50

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `915642e096846e6e41e6891b1e8e2e335051412e`. How does the store
resolve the selector, suspend the read and map the returned tag?

## Evidence

- Change types: non-ui
- Proof of change: Previously unregistered 894-byte FDE, now one **unmatched** comparison. Both jump tables reproduce. Trial registration failed the component coverage test (24 qualified of 25). The candidate remains outside the registry. The 24 registered windows (14,404 bytes) include 12 of the 48 distinct location-referencing FDEs. Of the 36 outside the registry, this one has a measured mismatch. No new identity credit.
- Runtime logs: [Offline comparison and tests](offline.log) and [input hashes, calls, tables, FDE, raw differences and masks](records.json). No execution of either ELF.
- Test results: Two rustc 1.95.0 builds reproduced the comparison. All 26 crate tests passed including all selectors, the maximum explicit height, deferred success and error, and cancellation. The verifier rejects an opcode change, a truncated candidate, a missing relocation and redirecting pending to earliest. All 16 focused Python tests passed after excluding the mismatch.

From the repository root, GNU objdump 2.42 and Python 3.12.3:

```sh
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-3
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
python3 -B -m unittest discover -s tests -p 'test_evm_rpc*.py'
objdump -d -Mintel --start-address=0x2a0bf50 --stop-address=0x2a0c2ce artifacts/node/115/hl-node
objdump -D -b binary -m i386:x86-64 -Mintel --adjust-vma=0x2a0bf50 "$p/bodies.bin"
```

## Observed in #115

ELF VAs, exclusive end 0x2a0c2ce. The poll has direct callers at
0x2a0b3fa, 0x2a0ba32, 0x2a0c37e and 0x2a0c9d6. Two panic arms reference
0x6444ff8 (evm_store.rs line 488 column 42). Both tables use signed
32-bit offsets relative to their own base. The verifier decodes the target
and the object's ten PC32 table entries independently.

| Table | Indices | Destination | Observation |
| --- | --- | --- | --- |
| 0x6012a4 | 0 | 0x2a0bf7e | Load selector and initial inputs |
| 0x6012a4 | 1, 2 | 0x2a0c27d, 0x2a0c270 | Separate panic calls |
| 0x6012a4 | 3 | 0x2a0c07f | Resume at the existing child |
| 0x6012b4 | 0, 1, 2 | 0x2a0bfb7 | Use the word from frame +24 |
| 0x6012b4 | 3 | 0x2a0bfb5 | Clear that word |
| 0x6012b4 | 4 | 0x2a0c265 | Return tag 2 without a read |
| 0x6012b4 | 5 | 0x2a0c006 | Use the explicit word from frame +8 |

Other than selector 4, the initial path copies the buffer at store +88
(length at +96), increments the reference through +104 and copies the
byte at +112. The selected height goes to frame +72. The child at frame
+32 receives 17 option bytes and calls 0x2a191e0. Child tag 3 returns
tag 4 and records state 3 at +241. On ready, the poll calls 0x29e6c90.
Tag 2 becomes tag 3 with byte 39 at output +16 and the child's 32 bytes
at +8 moved to output +24. The other ready tags preserve the block.
The normal return sets state 1, unwinding sets state 2.

## Interpretation and limits

Selector names follow the number-text mapping at 0x143e0e0. In
`src/evm-rpc/src/block_read.rs`, the pending selector yields Ok(None).
Reader failure converts to the enclosing store error. The exact error
names, option contents and block fields remain unknown. The harness
models the layouts and child lifetime. Its synthetic child, destructor,
and allocator do not establish the implementations behind those calls.

The build uses edition 2021, -O, overflow checks, one codegen unit,
ThinLTO and save-temps. Only the rebuilt Rust object section is in
`bodies.bin`. Raw equality is 756/894. Nineteen four-byte PC32, PLT32
or GOTPCREL displacements leave 753/818 equal, zero raw-equal bodies,
zero relocation-qualified bodies and one unmatched. No relaxations.
The second table reference has addend +12, the other fields −4.

The two spills at offsets 363 and 375 exchange rsp+16 and rsp+24.
At 0x2a0c1e9 through 0x2a0c208 the target writes r10/r9b to output
+8/+16 and rax/cl to +24/+32. The candidate writes rcx/al and r9/r10b
respectively. On the failure path the candidate sets al to 39 where
the target sets r9b. Both move the first payload word to +24. These
differences remain in the comparison. Next resolve the concrete error
layout and the child poll, then recheck the two transaction consumers.
Linked call destinations, exception data, runtime behavior and component
identity remain open.
