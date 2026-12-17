# RE-012 · Runtime writer cleanup on node #115

Issue #3927, component `node-runtime`, base `51380396669285a5593aaed6525116922d3c9dec`.
The question was which objects are released on the writer's normal and exceptional
paths. All addresses below are Linux x86-64 ELF VAs in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The two helpers were absent from the sharded registry on that base.

## Observations

The existing runtime writer pair drops at `0x56214f0` and `0x5a3b560`
(wave 11) each call the recursive helper at +0x5a and the entry helper at
+0xff. The exception path at +0xd6 calls `0x563df60` and `0x5a55220`
respectively. Both of these 254-byte FDEs call the same two helpers at
+0x4a and +0xcf. The verifier checks all ten direct calls in the captured ELF.
These edges support allocation of the helpers to the runtime writer path.
Other users can share them. Exclusive source ownership is unknown.

| Complete FDE | Raw equal | Outside relocations | Fields |
| --- | ---: | ---: | ---: |
| `0x5b1e430..0x5b1e559` recursive drop | 270/297 | 253/253 | 11 |
| `0x5b1f0d0..0x5b1f10c` entry drop | 45/60 | 44/44 | 4 |

The first helper releases byte buffers at +0 and +24, recursively drops
168-byte children in the vector at +48, releases its allocation and then
the byte buffer at +72. The recursive call at +0x60 has landing pad +0xb7.
Cleanup advances to the **next** child. A second unwind in the cleanup loop
lands at +0x123 and calls panic_in_cleanup. The second helper skips the
optional buffer for capacity zero or the signed minimum. Otherwise it frees
capacity times 32 bytes before tail calling the recursive helper. The
surrounding loops advance by 296 bytes per entry.

## Inferences and limits

`model/src/main.rs` independently models drop order and layout. The field
names, option and vector types and undropped bytes are layout hypotheses.
The model's three-way Pending enum yields only 238 bytes. A nested
`Option<Option<Vec<Entry>>>` probe yielded 254 but compared the tag against
the signed minimum plus two instead of testing its sign. Neither outer
body is credited. The next question is how the caller represents the two
non-vector states while retaining the hoisted inner sentinel.

## Evidence

Change types: non-ui

Test results: Run from repository root on x86-64 Linux with rustc 1.95.0,
Python 3.12 and pyelftools 0.33. The crate uses only repository paths.
Both release builds start with fresh Cargo homes and target directories.
The Rust test runs the local layout test only. Neither captured binary runs.

```sh
p=research/work-items/RE-012-node115-runtime-high-writer-cleanup
python3 "$p/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/writer-test" cargo +1.95.0 test --offline --locked --manifest-path "$p/model/Cargo.toml"
python3 -m unittest tests.test_node_runtime_high_writer_cleanup_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [records.json](records.json) includes raw differences, the
unmatched outer candidate, FDEs, CFI instructions and LSDA bytes through
the type table base. Both CFI programs and the recursive LSDA span match.
No claim covers CIE pointer placement, the complete exception section or
the integrated node. No acceptance gate changes.

Runtime logs: [offline.log](offline.log) records the two builds, Rust test and
negative controls. [bodies.bin](bodies.bin) concatenates the unmodified linked
Rust symbols. The only masks are four-byte fields from `.rela.text` with
addend -4. PLT32 direct branches must reach the rebuilt Branch symbol and
`0x5b1e430` respectively. Resume calls resolve through each ELF's PLT and
JUMP_SLOT import. GOTPCREL calls and jumps resolve through RELATIVE entries
to the respective allocator and panic symbols. Target identities follow
registry witnesses `node115-native-w3-tls-0320` and `node115-std-1680cab`.
Every source and target byte was individually toggled at bit zero and
each kind was swapped. All 729 mutations failed comparison.
