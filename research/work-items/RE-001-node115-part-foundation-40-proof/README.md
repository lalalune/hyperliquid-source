# RE-001 #3906 foundation character requests on node #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277`. Independent MIT Rust in
`src/node115-newline-requests/src/character.rs` and `tests/character.rs`.
The no_std crate uses core alone. Its existing write_lines and synthetic
node115_newline_probe cover bulk callbacks. The existing target_emulation
and target_vectors tests exercise that path. Neither unit supplies the
neighboring character method. The new method shares the caller’s flag.
An initial lib.rs edit failed make verify because the RE-014 packet pins
that file and Cargo.toml. Both are unchanged here. The test imports the
standalone no_std unit by path alongside the Cargo library. Public crate
re-export remains pending coordinated evidence migration.

## Observations

The catalogue already credits node115-thinlto-1686bd0 and node115-std-1686b70.
No additional window or gate requested. No 1686bd0 seed hit. The FDE index
rows 5438 and 5437 lead to the raw records in offline.log. We check their
CIE pointer, pcrel sdata4 encoding, start and range, full body hashes and
instruction partitions. All addresses are ELF VAs. RELATIVE writers at
0x6407910 and 0x6407918 bind adjacent +24 and +32 slots of the adapter table
at 0x64078f8 to 0x1686bd0..0x1686e46 and 0x1686b70..0x1686bcf respectively.
The bulk helper also has a writer at 0x64e00a0. Both methods read state at
+0/+8/+16 and address the same four spaces at 0x45a128.

The six byte cases in RE-014-node115-field-adapter-byte-arm leave a width
question open. See offline.log for all 37 character instructions. Zero flag
branches at 0x1686b8a directly to 0x1686bb7. Otherwise R12D preserves ESI
across the +24 indent call. Zero AL rejoins at the same comparison.
Failure returns AL=1 without an owned flag store. At the join, CMP ESI,10
and SETE [R14] compare 32 bits and write one byte. The +32 method receives
ESI via JMP RAX without any subsequent status normalization.

## Inference and limits

The catalogue write_char identification supports modeling ESI as a Rust
char. U+010A, U+1000A and U+10FF0A must clear the flag despite their low
byte. We restrict inputs to valid scalars. Callbacks return normally,
preserve callee-saved registers and have valid storage. Synthetic status
bytes and flag edits test register and store ordering. They do not establish
which values a real formatter permits. The mixed test supplies its own UTF-8
writer. Concrete writer identity, aliasing, unwind and rendered target output
remain open. Next trace a concrete writer's +32 implementation.

## Evidence

Change types: non-ui

Test results: Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc 1.95.0,
Linux AMD64. Five integration tests passed, including 3717 prior bulk rows.
Two new tests cover shared state and failures. Commands below run at repo root.

Proof of change: verify.py projects three paths from pinned operands and
branches and builds the actual library and probe.rs with rustc -O and panic
abort. Across 17 scalars, four flags and scripts for reachable calls, all
2499 traces match on request kind, argument, entry flag, status and final
flag. A private copy of the CMP with immediate 11 redecoded below the hash
check disagrees on 240 traces. Recompiling with an eight-bit predicate fails
360 traces. This is a static path model, with no target execution, compiler
identity claim, normalization masks or second-build reproducibility claim.

Runtime logs: offline.log retains disassembly, hashes and witnesses.
cargo.log records the release suite. Only independently compiled code runs.

## Reproduce

```sh
p=research/work-items/RE-001-node115-part-foundation-40-proof
make doctor
make verify
mkdir -p work/f40
cargo +1.95.0 test --offline --locked --release -j2 --manifest-path src/node115-newline-requests/Cargo.toml --target-dir work/f40/target
python3 "$p/verify.py" > work/f40/replay
cmp "$p/offline.log" work/f40/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
