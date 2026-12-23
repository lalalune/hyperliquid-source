# RE-010 #3919 · part-exchange-03 · Bole entry through lookup B

Linux AMD64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0010df541247368a9c7a766b44da5b31c066b551. Independently authored MIT Rust and static offline checks.

## Scope and observations

The exchange catalogue lists src/node115-bole-entry-prefix. Its no_std lib.rs
stops before either lookup. input_only_driver.rs serializes that frontier.
The original two test files cover selection and bounds. The RE-001 prefix
manifest pins the library and driver. The new deque_entry.rs builds alongside
the library with sysroot alloc and no third-party crates. The new Cargo test
includes that unit by path. Existing callers and frozen fixtures stay unchanged.

No hex seed for 0x2c80670 was found. The unwind index points to FDEs
0xd87d80 and 0xed0598. verify.py checks their actual CIE encoding and PC
ranges, contiguous disassembly and internal branch targets. See offline.log
for target bytes' hashes, xref and disassembly.

* At 0x2c80713 the primary key is saved at rsp+0x20. JNO reaches 0x2c80774.
  The call at 0x2c80780 passes rbp+0x6c8 and that saved key to 0x4556410.
  An odd AL or unsigned RDX >= length leads to 0x2c809c5 and raw 2.
* On a hit, head + logical index wraps by one capacity subtraction on >=.
  The stride is 184. The value starts at row+8, so the load at 0x2c807ec
  reads row+24. The old counter stays in R12. INC and CMOVE select MAX
  on wrap before storing at +0x38. We project the word and counter only,
  skipping the independent floating addition and user pointer load.
* In the split search, RDX holds the first slice length. At 0x4556443
  the key in physical slot zero is compared to the requested key.
  Equality jumps straight to RET at 0x455652c with EAX zero. For sorted
  [1,3,3,3,8] split after two rows, this chooses index 2. Contiguous
  search advances on equality (CMOVA restores only on greater) to 3.
  These duplicates distinguish the paths. Their production reachability
  and any uniqueness invariant are unknown.

## Comparison and limits

VecDeque and Row are inferred representations. Require valid sorted storage.
The deque supplies capacity, head and length for B. The prefix header
discriminates lanes and map_len matters only on A. Prior domain restrictions
remain. A stays pending. No reconstruction of the later order, original types,
floating effects, runtime state or whole caller identity is claimed.

The standalone optimized search emitted 310 bytes against 308. Zero raw
or relocation-qualified matches claimed. The CFG check follows direct jumps,
skips NOPs, compares conditional mnemonics and both ordered edges, and requires
exact bytes for all remaining instructions, including RET. A shared return
tail in the target corresponds to duplicated instructions in the build.
All decoded instructions must be visited. No relocation masks. Only search
receives this comparison. The continuation has behavioral tests and caller
disassembly. Earlier RE-010-node115-exchange-bole-order and RE-001-node115-alt-l1map-rows
already cover both windows. No new registration or gate credit.

## Evidence

Change types: non-ui

Test results: Base plus this packet and its two Rust files. Nine release tests
passed including 5 heads × 15 keys × 3 counter starts. make doctor and
make verify passed. Full integration suite deferred to reviewer.

Proof of change: The prior prefix returned Lookup B even for missing keys.
advance resolves those to raw 2 and changes the counter only after a hit.
The verifier rejects JE changed to JNE and CMOVA changed to CMOVBE in
private copies. An initial control flipped an opcode prefix and failed
decoding. The retained controls flip condition bits at valid boundaries.

Runtime logs: offline.log and tests.log contain static comparison and local
Rust test output. No captured execution. From repository root run

```sh
p=research/work-items/RE-010-node115-part-exchange-03-proof
make doctor
make verify
python3 -B "$p/verify.py" >work/ex03-replay.log
diff -u "$p/offline.log" work/ex03-replay.log
cargo +1.95.0 test -j2 --locked --offline --release --manifest-path src/node115-bole-entry-prefix/Cargo.toml --target-dir work/ex03/cargo
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
