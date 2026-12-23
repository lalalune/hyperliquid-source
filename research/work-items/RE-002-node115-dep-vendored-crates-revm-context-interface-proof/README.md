# RE-002 #3929 · revm-context-interface initial gas cleanup on #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `ee38fbde8dec62a8a014d28f7267553dfddc16a7`. Scope is this packet only.

## Observations

The six file offsets in [offline.log](offline.log) reproduce the source list in
[the inventory](../RE-002-node115-vendor-inventory/inventory.json) and the count
and first offset in [build provenance](../RE-002-build-provenance/provenance-115.json).
Neither supplies a version. There is no literal `z_forks/revm-context-interface/`.
The ELF comment contains rustc 1.95.0 (59807616e 2026-04-14) and LLD 22.1.2.

Three 3617-byte FDEs contain calls at +0x8cc with ESI set to 11, pushes of
zero and RAX, and 16 bytes of stack cleanup. The calls at 0x2a1e61c,
0x4fb842c and 0x4fb925c use slot 0x64e6ff0 for 0x5be3cd0. These are
selected static callers, with no assertion about execution or completeness.
The verifier decodes from each FDE start and checks actual .eh_frame records.

The 143-byte calculate_initial_tx_gas wrapper still matches the target hash in
[gas bindings](../RE-002-node115-rust-revm-gas-bindings/roots.tsv).
Its constructor result is saved in R14 and on the stack. The call at
0x5be3d1a resolves to 0x5be0720, now attributed by catalogue entry
`node115-ovf-vendor-5be0720` to GasParams::initial_tx_gas
(19.0.3 with overflow checks). The earlier bindings table left that label open.
Both the return path and the block ending in _Unwind_Resume decrement [R14]
atomically and skip cleanup on nonzero. Their calls through 0x64e6cd8
resolve to the same helper.

## Coordinator candidate

`[0x5be3ec0,0x5be3ede)` is one complete 30-byte FDE with no overlap in
the base catalogue windows or extent mismatches. The helper loads the pointer,
returns for the -1 sentinel, atomically decrements the word at +8 and returns
if nonzero. Otherwise it tail-jumps with size 2064 and flags zero through
0x64df4a0 to 0x635de30. The 165-byte destination hash matches
`node115-native-w3-tls-0320` (_rjem_sdallocx). All eight logged edges use
R_X86_64_RELATIVE addends. The source object's sole R_X86_64_GOTPCREL
relocation at +25 has addend -4 and names that same allocator operation.
Only bytes [25,29) are excluded from byte equality. The verifier checks
the linked operand independently. The log retains both full hex bodies.

## Interpretation and limits

An independently authored Rust harness instantiates alloc::sync::Arc::drop_slow
with a 2048-byte payload and a sized-free allocator adapter. The two counters
explain the remaining 16 bytes. The stock build emits 33 bytes and passes
alignment 8 to Rust deallocation. Changing only the allocator configuration
reproduces all 26 fixed bytes. A separate mutation changes the size to 2065
without changing the branches or length and fails comparison.

This supports an Arc layout and cleanup ABI. The payload type is a witness.
The wrapper attribution admits both 19.0.3 and 41.0.0. The callee attribution
and gcc-revm4003 reference Cargo.lock favor 19.0.3 among tested references.
The logged checksum belongs to that reference lock. No public crate rebuild
or private source identity is claimed. Local edits, feature selection, exact
node lock, original allocator implementation and caller business semantics
remain unresolved. No coverage registration or gate change.

## Evidence

Change types: non-ui

Test results: From the repository root on Linux AMD64 with Python 3.11+,
pyelftools 0.32, Capstone 5.0.7 and rustc +1.95.0, run

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-revm-context-interface-proof
make doctor
make verify
python3 "$p/verify.py" >work/ctx-replay.log
diff -u "$p/offline.log" work/ctx-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Proof of change: [verify.py](verify.py) compiles [layout.rs](layout.rs)
with `rustc +1.95.0 --crate-type lib -O --emit obj` with and without
`--cfg sized_free` and verifies the unregistered helper and caller edges.

Runtime logs: [Static offline comparison and controls](offline.log).
No captured code was run.
