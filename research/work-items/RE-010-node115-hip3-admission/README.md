# RE-010 · HIP-3 liquidator transfer admission at 0x2c0cb20

Issue #3924, action-dispatch. Static Linux x86-64 node #115 only.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 13f3356b012ee32c6c432971748a91e9b5856919. All addresses are linked VAs.

## How does central arm 82 select a DEX?

The call from central table entry 82 at 0x2bdab62 reaches
0x2c0cb20..0x2c0d184. This 1,636-byte FDE includes prior-key admission,
the name and DEX checks, two shared checks, handoff and cleanup.
The [original probe](../RE-010-node115-hip3-liquidator-transfer/README.md)
produced 1,542 bytes for this wrapper. Its negative result remains
reproducible, including its four separate direct and timed callee gaps.

After prior-key acceptance, a name of at least 101 bytes produces
0x158 with the header address. Otherwise 0x64e6a68 resolves to
0x446af70, receiving the table at exchange +0x7c0 and the borrowed
name. Return tag 0x1a2 selects the DEX index at record +0x50.
A fresh set receives one key of kind 2 at 0x243d590. Admission uses
the effective user at 0x2c202b0 and 0x2c206b0 with mode zero.
The handoff to 0x285e370 passes the original user.

The [Rust projection](main.rs) converts the resolver success to its
index before allocating the set. Propagating the selection result
directly with `?` recovers the error copy sequence beginning at
+0x455. The first 16 bytes at stack +0xe0 pass through +0x150
before the remaining 80 bytes reach the output. The checks reuse
the arm 29 ABI projection and production key types. The compiler
option `-cold-callsite-rel-freq=1` reproduces the cleanup layout.
The original optimization flags and source structure remain unknown.

## Comparison

The two fresh rustc builds produce identical text and metadata.
Raw equality is 1,566/1,636. All 1,564 bytes outside the 18 RELA fields
agree. Every field has width four and addend −4. Placing the 17 calls
and the bounds location reproduces all 1,636 bytes. The verifier
checks the central switch edge, three relative GOT entries, dynamic
memcmp import, the CFI in the FDE at 0x1189aac and all 52 LSDA bytes
at 0x26ce2c. The IndexMap panic data at 0x6493b30 differs in path
and line (762 in #115, 697 in the rebuild). The comparison assumes
valid native records. External declarations leave the service calls
unresolved. Their bodies, metadata and data placement receive no
text credit. Identity remains open.

## Evidence

Change types: non-ui

Proof of change: [Unlinked object text](rebuilt.hex) and [input hashes,
relocations, placement and raw differences](records.json).

Test results: Eleven targeted tests passed, including damaged operands,
guard and copy changes, CFI, LSDA and truncation controls.

Runtime logs: [Offline verification and Cargo summaries](offline.log).
No captured binary was executed. Reproduce from the repository root
with Python 3.12, Capstone 5.0.7 and rustc 1.95.0.

~~~sh
p=research/work-items/RE-010-node115-hip3-admission
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_hip3_admission_115 tests.test_action_dispatch_hip3_liquidator_transfer_115 tests.test_action_dispatch_closure_115
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
