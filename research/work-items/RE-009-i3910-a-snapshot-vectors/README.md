# RE-009 #3910 · Snapshot vector cleanup in lower storage FDEs

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a3b36188d87ce1d2586de20425b261b58850664f`. Addresses are linked ELF VAs.

## Scope and evidence

At the base, after `make fde-index`, run the following in the repository root
to reproduce the lower-address RE-001 disjoint **lower bound**.

```sh
PYTHONPATH=research/work-items/RE-009-i3910-storage-residual-fdes python3 - <<'PY'
import residual as r
rows = [(s,e) for s,e,_ in r.storage_disjoint() if e <= 0x4000000]
windows = [w for w in r.load_registry(r.ROOT)['windows']
           if w['target']=='node115' and w['start'] < 0x4000000]
covered = {(w['start'],w['end']) for w in windows if w.get('comparison_mode') != 'extent-mismatch'}
print(len(rows), sum(e-s for s,e in rows))
print([(hex(s),e-s) for s,e in rows if (s,e) not in covered])
print([hex(w['start']) for w in windows if w['component']=='storage'
       and w.get('comparison_mode') == 'extent-mismatch'])
PY
```

83 FDEs / 45,435 bytes, 7 without exact registry intervals / 10,836 bytes,
zero storage extent mismatches. Registry presence says nothing about operand
integrity of historical windows. This packet does not adopt their credit.

| Start | Bytes | Base gap |
| --- | ---: | --- |
| 0x23128d0 | 316 | recursive cleanup called at 0x26b173d |
| 0x24ab0b0 | 202 | 208-byte entries, called at 0x24a9e7a, 0x24a9e86, 0x24a9f0d |
| 0x24ab350 | 202 | 200-byte entries, called at 0x24aa51a, 0x24aa526, 0x24aa5ad |
| 0x25d3f20 | 3467 | db_home.rs checkpoint scan and selection |
| 0x26b16d0 | 300 | root cleanup called at 0x269aab5 and 0x269ab58 |
| 0x2b2be60 | 1681 | block_reader.rs point task |
| 0x2b7f5b0 | 4668 | root helper called at 0x269a7f4 |

The vector callers are the two registered trio/pair drops in
[wave 2](../RE-009-i3910-storage-snapshot-drops-wave2/README.md).
The [leaf comparison](../RE-009-node115-snapshot-drop-leaf-compare/README.md)
previously compared two native bodies. Here an independent build of
`src/node115-db/src/snapshot.rs` yields both 202-byte Vec drops and the
297-byte record drop. Each vector loop tests a qword and chooses +8 for
nonzero or +32 for zero. Normal and exceptional releases use capacity times
the same stride. Recursive cleanup at 0x230af10 releases byte buffers at
+0, +24 and +72, and traverses children at +48 with stride 168. The Rust
enum, Vec types and opaque fields project these observations. Original type
names, nonzero tag values, serialized layout and opaque contents remain unknown.

## Comparison

Scanning all complete 202-byte FDEs below 0x4000000 gives seven per stride,
including both base gaps. The other twelve are shared compiler bodies with
no exclusive ownership claim. All 14 are registered as rust-core under
storage. 0 raw-equal bodies, 14 relocation-qualified, 2,507/2,828 raw
bytes equal and all 2,492 bytes outside relocation fields equal. The
record helper is checked independently and excluded from registration.

[records.json](records.json) links the raw difference offsets to two linked
STT_FUNC excerpts and their actual .rela.text fields. For both strides the
four-byte PLT32 fields at +47 and +140 call the record drop. GOTPCREL at
+101 and +184 reaches 0x64df4a0 → 0x635de30 (_rjem_sdallocx).
PLT32 +192 reaches 0x63f0a50 (_Unwind_Resume). GOTPCREL +198 reaches
0x64df4c0 → 0x1680cab (panic_in_cleanup). The latter two local function
identities use the RE-002 jemalloc and sysroot source links. Every copy
must agree on all six destinations including slot addresses. No other
external calls, literals or vtables occur in the two loops. The helper has
eleven independently checked fields, including its recursive calls.
No operands are written back. The verifier also compares FDE instruction
streams excluding terminal zero padding and the first 24 LSDA bytes through
the type table base. CIE and personality equivalence remain open.

## Reproduce

From the repository root with Python 3.12.3, rustc 1.95.0 and vendored
Cargo.lock dependencies, including tikv-jemallocator 0.6.0, run

```sh
p=research/work-items/RE-009-i3910-a-snapshot-vectors
export CARGO_HOME="$PWD/work/storage-a/empty"
python3 "$p/verify.py" --rebuild
python3 "$p/verify.py"
python3 -B -m unittest discover -s tests -p test_storage_a_snapshot_vectors_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/Cargo.toml -- --test-threads=1
python3 tools/byte_window_overlaps.py
```

The probe compiles the module directly with edition 2021, opt-level 3,
ThinLTO, overflow checks, 16 codegen units and --emit-relocs. It is never
executed. Two target directories yielded identical 701 excerpt bytes.
The exact linked replay depends on linker and dependency layout.
[Offline log](offline.log) includes the Rust tests and one-bit corruption
at every body position, a redirected allocator slot and LSDA drift.
No captured binary ran. Five base gaps remain. Next trace 0x23378b0
through both root cleanup callers. No gate change or whole-node claim.
