# RE-009 · Stale EvmState checkpoint removal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. The [native checkpoint
implementation](../../../src/node115-db/rocksdb-checkpoint/lib.rs)
calls [retry.rs](../../../src/node115-db/rocksdb-checkpoint/retry.rs)
on an existing shard directory. Use private synthetic output trees only.
This operation can remove an incomplete EvmState directory recursively.

## Caller and retry order

The [property and creation study](../RE-009-node115-rocksdb-checkpoint-properties/README.md)
located removal between object creation and the call to RocksDB. The
directory check at 0x1698c3a skips removal on a false result. On a true
result the caller passes the ten bytes of remove_dir, clears ECX at
0x1698c5c, then calls 0x1561530. A nonzero result is disposed of through
its first virtual method at 0x1698c6e. Both outcomes proceed to 0x1698c80.

0x1561544 saves RCX in RBX. The first attempt precedes the test of RBX
at 0x15615fc. Failure and a zero RBX select three doubles from
0x467738 through 0x46774f. The [duration function](../RE-001-node115-foundation-cadence/README.md)
at 0x15ed960 receives each value through slot 0x64e0f70. They convert to
1, 50 and 1,000 milliseconds. Both loop bodies use clock_nanosleep through
0x64e11e8 with clock 1 and flags 0. The interrupted sleep paths check
error 4. Each failed removal replaces the last error and advances eight
bytes. The failure formatter at 0x44b859 names sleep_retry and includes
the operation, sleep times and last error.

| Path length | Initial call | Call after sleep | Success | Next delay |
| --- | --- | --- | --- | --- |
| 0 to 383 bytes | 0x15615ad | 0x1561765 | 0x156176d | 0x1561798 |
| 384 bytes or more | 0x15615dd | 0x15618e0 | 0x15618e8 | 0x1561911 |

The short branch passes through CStr validation. The long branch supplies
the 0x5cad7a0 adapter to 0x5c78ed0. Its tail jump resolves to the same
Rust remove_dir_all_modern at 0x5ca0ef0. The existing sysroot comparisons
node115-std-5ca0ef0 and node115-w2-thinlto-5ca0ff0 identify that function
and its recursive implementation. At 0x5ca0f78 the symlink case reaches
unlink through 0x64e0a38. The ordinary case jumps to 0x5ca0ff0.

The implementation uses the fixed delays for this caller, returns the
last IO error to its caller and discards it there. It does not implement
the generic custom-delay interface or the formatted error wrapper.
The rebuilt helper unrolls the attempts into four direct calls and is
1,091 bytes versus 1,080 in the target. [Raw negative comparison](comparison.json)
includes both bodies and the compiler relocation operands. No byte credit
is requested for this helper. The complete storage identity gate stays open.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0 at opt levels 0 and 3, native release tests,
Capstone 5.0.7. Six complete FDEs, 607 instructions and 85 rejected
mutations, including every byte of the delay table.

Proof of change: A simulated sleeper checks every success position and
exhaustion, exact delay order and return of the final error. Real local
fixtures exercise paths of 383 and 384 bytes, a link to a populated
directory and a persistent file collision. The [native integration log](../RE-009-node115-rocksdb-checkpoint-properties/validation.txt)
covers successful stale removal before snapshot creation and reopening.

Runtime logs: [Offline validation](validation.txt). The captured node was
only parsed statically. No wall-clock timing or crash recovery claim.

From the repository root run the following with cached dependencies.
The native builds use the archive settings described in the creation study.

```sh
set -e
z=research/work-items/RE-009-node115-checkpoint-removal-retries
y=research/work-items/RE-009-node115-rocksdb-checkpoint-properties
bash "$z/check.sh"
t=$(mktemp -d "$PWD/work/retry-build.XXXXXXXX")
bash "$y/check.sh" "$t"
python3 -B "$z/compare_removal.py" "$t"
(cd "$z" && sha256sum -c MANIFEST.sha256)
```
