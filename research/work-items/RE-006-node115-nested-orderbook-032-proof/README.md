# RE-006 #3915 · Reserve diagnostic ownership on unwind

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `0010df541247368a9c7a766b44da5b31c066b551`. Only this packet changes.

The dependency-free Cargo child `src/node115-priority-three/element-builder`
implements reserve validation and upsert using core and alloc. The parent
projection has no Cargo dependency on it. Its directory placement does
not prove a matching-engine connection. The child's Rust returns typed
violations. The [upsert study](../RE-010-node115-bole-reserve-upsert/)
identified the checks and map operations but left unwinding outside its
interpreted paths. This static probe binds those diagnostics to their
cleanup callers. It is separate from production Rust.

## Observations

The verifier reads PC-relative FDEs and their language-specific data areas
(LSDA) from the ELF. It checks 11 protected calls across seven nonzero
landing pads, including the instruction boundaries and cleanup-only action
fields. The offline log includes all 13 table rows, even the zero pads.

| Validator call sites | Landing pad | Data passed on cleanup |
|---|---|---|
| 0x369fa71, 0x369fc24, 0x369fd1f, 0x369fe1a | 0x369fef9 | Vector at rsp+0x10 only |
| 0x369fc3b | 0x369fec7 | Temporary at rsp+0x110 then vector |
| 0x369fd36 | 0x369fead | Temporary at rsp+0x128 then vector |
| 0x369fe31 | 0x369fe93 | Temporary at rsp+0x140 then vector |

Each formatter receives the temporary address. Growth occurs on length
equal to capacity, before the 16+8 byte copy and length increment.
On a growth unwind the temporary's first word gates release of the
second word's pointer. Both branches then reach vector cleanup.
On normal return 0x369fe61 exports the three words through saved RDI.

| Upsert call sites | Landing pad | Data passed on cleanup |
|---|---|---|
| 0x36a1b67, 0x36a1b74 | 0x36a1bf9 | Full drop at rsp+0x20 |
| 0x36a1b7e | 0x36a1bcf | Outer allocation only at rsp+0x20 |
| 0x36a1bc7 | 0x36a1c03 | Full drop at rsp+0x80 |

The two validation calls use different output locations. Creation
(0x36a1af7) tests length at +0x30 and reuses +0x80 for insertion output.
Its cleanup changes at 0x36a1b79, exactly after the second insertion-side
call. The existing-record path (0x36a1756) tests length at +0x90 and
can reach 0x36a1bc7 through the unsigned bounds branch at 0x36a1898.
Both full drops converge at 0x36a1c0e. Validator calls themselves have
zero caller landing pad.

## Interpretation and limits

0x36de8c0 walks length entries at stride 24, skipping inner releases
with zero first word. Nonzero outer capacity tail-dispatches with size
24 times capacity. The common release slot 0x64df4a0 resolves to
0x635de30. The outer-only pad applies the same size calculation and
skips element traversal. This is consistent with distinct ownership
before and after transferring an entry into a vector. The validated
upsert paths enter these calls with zero diagnostic length. A nonempty
drop there is not established. Landing pads describe static obligations,
not observed exceptions or proof that a callee can throw. No allocator,
personality, full handler, book transition or compiled Rust equivalence
claim. No normalization or gates changed. The helper already has window
`node115-w20-unattributed-b-36de8c0`. No new registerable window.

## Evidence

Change types: non-ui

Test results: [checks.log](checks.log) records base checks and four
passing child tests. Doctor reports exact rebuild unavailable.
[offline.log](offline.log) records the static analysis and controls.
From the repository root on Boat Linux AMD64 with Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.32, run

```sh
make doctor
make verify
CARGO_TARGET_DIR="$PWD/work/032target" cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-priority-three/element-builder/Cargo.toml
p=research/work-items/RE-006-node115-nested-orderbook-032-proof
python3 "$p/verify.py" >work/032-replay.log
diff -u "$p/offline.log" work/032-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: After authenticating the ELF, two private one-byte
mutations redirect the insertion LSDA entry to the existing-record pad
and change that pad's stack argument respectively. Each fails its own
binding check independently of the digest. No captured code ran.
