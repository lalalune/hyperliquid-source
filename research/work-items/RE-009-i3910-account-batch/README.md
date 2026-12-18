# RE-009 #3910 · Account table delete and the write helper

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison on `e63905d80d` with the storage lane rebased through
`c36334d887`. New probe adapted from the MIT [slot delete](../RE-009-node115-db-table-delete/README.md).
The dependency helper is from published rocksdb 0.21.0 (Apache-2.0).

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e, LLVM
22.1.2), Cargo +1.95.0, Python 3.12, pyelftools 0.33, libclang and the
locked dependency cache. Use two fresh directories immediately under work/
so that the original binding generator resolves the repository header.

```sh
p=research/work-items/RE-009-i3910-account-batch
for i in c d; do
    bash "$p/build.sh" work/b14$i >work/b14$i.log 2>&1
    python3 -B "$p/census.py" work/b14$i >work/${i}14.log
    cmp work/${i}14.log "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `--write` on the first census invocation to regenerate census.json and
bodies.bin. Use `--register` to run register_census_delta and move the two
records to fp-storage, followed by `make catalogue`. The slot packet supplies
Cargo.toml, Cargo.lock and the bindings-only librocksdb-sys replacement.
Both builds used offline release ThinLTO, overflow checks, opt-level 3,
256 CGUs, tikv-jemallocator 0.6.0 and save-temps. The write variant adds
one caller returning success and sets 3 CGUs for the final crate only.
Unresolved C symbols are allowed at link time. No probe or captured binary
was executed. Bindgen emits naming warnings.

## Evidence

All addresses are ELF VAs, end exclusive. The [account removal](../RE-011-node115-account-checkpoint-remove/README.md)
caller at 0x3c27ba0 reaches the first function by E8 at 0x3c27ce8.
[Raw results](offline.log) and [compiler bodies, bindings and unwind records](census.json)
reproduce in both builds.

| Function | Extent | Unplaced equal | Outside RELA | Placed equal |
| --- | --- | ---: | ---: | ---: |
| Account delete | 0x3d4c310..0x3d4c43d | 245/301 | 241/241 | 301/301 |
| DBCommon::write | 0x3d5eba0..0x3d5ed0d | 293/365 | 293/293 | 365/365 |

At +0x18 the delete copies 16 and 4 bytes into the stack slot at rsp+0x50
before taking self+0x20. The key call at +0x37 uses the new slot. The
batch count selects immediate destruction or a write at +0xca. The write
helper calls rocksdb_write through 0x64e6f78, then releases both batch and
options. A failed options allocation branches to a panic with
db_options.rs line 3195, column 9. The message and coordinates match the
dependency object. The file paths and their lengths differ. Only the
versioned source suffix and vendor suffix are checked respectively.

For each complete STT_FUNC, the comparator checks the target FDE PC and
range, CFI, CIE with a separately checked personality slot, and 20 and 28
LSDA bytes. The initial comparison excludes only four bytes per actual
RELA entry. Placement uses S+A-P with addend -4 on zero fields. It takes
14 shared destinations from the slot delete at 0x3d4c6a0 and the address
key from the existing EVM record at 0x3d48020. That key rebuild also
matches 287/287 outside fields with 28 LSDA bytes, without repeat credit.
For the 18 write references the independent witness is the 370-byte
[other write](../RE-009-i3910-rocksdb-crate-census/README.md) at 0x2a0e680.
Both witness hashes, their displacements and ordered symbols are checked.
GOT slots are followed through .rela.dyn, external names through dynsym
and _Unwind_Resume through the jump slot. The resulting bodies.bin uses
no instruction bytes or operands from either compared target body.

## Interpretation and limits

An explicit array copy before taking the table reference reproduces the
observed order. A direct copy gives 282 bytes. Nesting the array construction
in the argument gives 301 but changes bytes +0x18 through +0x2c inclusive.
The default write build gives 370 bytes. The smaller write takes the native
handle directly and omits a return-pointer move. These observations fit
LLVM argument promotion and provide no evidence for the exact original
Rust spelling or overall build profile. Table names and unused fields are
inferred. Every placed byte is flipped separately as a negative check.
Shifted and truncated bodies and shifted exception data also fail.

The two selected windows contribute 301 first-party bytes and 365 dependency
bytes. This is conditional on witnessed target layout and two distinct
compiler configurations. Native linking, the full helper graph, whole data
and unwind placement, storage ownership denominator, crash behavior and
integrated equivalence remain open. No gate change. Next compare the
companion DB read at 0x3d5e960 under the same caller-sharing conditions.
