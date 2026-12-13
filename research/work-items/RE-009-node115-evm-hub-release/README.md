# RE-009 · EVM hub input and allocation cleanup

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Which reference is released?

[The EVM fold](../RE-009-node115-native-hub-fold/README.md) opens
one shard. The constructor at 0x38b3ad0 saves the input pointer in
RBX at 0x38b3ae1 and passes it with a cache pointer and tag 2 to
0x37befd0. On return the 24-byte map moves from RSP+8 to RSP+0x48.
Two words set to 1 at +0x20 and +0x28 precede the string at +0x30.
The 64-byte allocation at 0x38b3d61 receives these four 16-byte chunks.
The landing pad at 0x38b3f2a passes **RSP+0x20** to 0x38ea850. This
accounts for the two-word offset of the home and the map in that drop.

| Argument | FDE start | String / map | Iteration guard | Slow release via R15 |
| --- | --- | --- | --- | --- |
| Input descriptor in RBX | 0x38fe5f0 | +0 / +24 | 0x38f40d0 | 0x64e2100 → 0x1697d00 |
| Temporary with two counts | 0x38ea850 | +16 / +40 | 0x38f3ad0 | 0x64e20f0 → 0x1697b60 |

The success call at 0x38b3dac and unwind call at 0x38b3f79 both pass
RBX. [Restore](../RE-009-node115-owned-evm-restore/README.md) reaches
the same input release at 0x38b3aae. The [first ownership probe](../RE-009-node115-db-hub-ownership/README.md)
identified the directory and database slow paths. In each destructor,
the iterator advances through 0x3907b70. The slot at node + 8 + 8 × index
holds the reference whose strong count is decremented. The zero case
passes the slot address to R15. Each guard continues iteration with
the same slow target as its parent.

## Reconstruction and controls

The linked [probe](probe.rs) consumes the native `OwnedHome<true>`
and creates an `Arc<NativeHub>`. It supplies the same rendered root
separately and isolates the one-item collection and allocation. [The
library](lease.rs) owns the open and final releases. A previous local
module experiment emitted direct slow calls in a 247-byte input drop
and a 244-byte plain hub drop. Neither qualified. A plain hub with
the count prefix omitted would also address the wrong fields.
The Rust types are inferred from the offsets, callers and independently
built functions. The compiler's original unit boundaries remain unknown.

The [verifier](verify_release.py) decodes every direct caller found by the
E8/E9 displacement scan of .text and records each enclosing FDE hash.
It compares entire live function sections, allows four-byte PLT32
and GOTPCREL fields with addend -4, and checks the target displacement,
slot or import and rebuilt symbol at each field. The two guard objects
have identical bytes. The two distinct Arc slow symbols must each agree
with their respective parent and guard. See [records](records.json)
and [raw object bytes](rebuilt.hex). The database guard at 0x38f3ad0
was counted previously. Only three new sysroot functions qualify,
616 bytes total. No constructor, caller, other helper, linked data,
exception table or ELF equivalence is claimed.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0, release ThinLTO, overflow checks, jemalloc,
one codegen unit for the executable and Capstone 5.0.7. From the root
with the locked dependencies cached, run

```sh
export ROCKSDB_LIB_DIR=$(realpath work/target/pr-merger-1-w2-rdb/release/build/librocksdb-sys-*/out)
export SNAPPY_LIB_DIR="$ROCKSDB_LIB_DIR" BZIP2_SYS_STATIC=0 TMPDIR=/dev/shm
p=research/work-items/RE-009-node115-evm-hub-release
bash "$p/check.sh"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

Proof of change: Both build directories passed the shared hub, surviving
database, exclusive lease, zero-cache reopen and rejected home controls.
The two panic messages per run are caught by the harness. Across all four
comparisons the verifier rejects 740 single-byte changes including 80
changes inside displacements. Only synthetic databases were opened.
Node #115 was read statically.

Runtime logs: [Offline probes and comparisons](validation.txt).
