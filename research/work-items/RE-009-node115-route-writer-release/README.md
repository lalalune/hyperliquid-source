# RE-009 · Route writer release and retry

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. The binary was read statically.

## Which releases run after a route construction fails?

The [six routing calls](../RE-009-node115-db-router-callers/README.md)
lead to three sets of landing pads. Each releases the prefix allocation and
the native handle before the optional writer and tree. The table below
follows the writer at +72. The early release passes this address directly.
The other two test its leading word for a negative value before calling.
Both branches of the [EVM load](../RE-009-node115-loaded-evm-tables/README.md)
use the same tree destructor for each table.

| Owners | Writer | Buffer cleanup | Name cleanup | Buffered file drop |
| --- | --- | --- | --- | --- |
| Unfinished EVM | 0x3d09a90 | 0x3cef1c0 | 0x3d0ef60 | 0x41d42a0 |
| Loaded EVM | 0x38f9130 | 0x38eb5c0 | 0x38fa090 | 0x41d42a0 |
| RPC | 0x5b1f1c0 | 0x5b0b790 | 0x5b20840 | 0x582c410 |

In all three writers, a present stream at writer+72 reaches 0x14c3950,
0x1533e80 and, on flush error, 0x14c4d00. Thus a release can make the first
open. The buffered file at writer+96 has its descriptor at writer+124.
The buffer cleanup on unwind reaches the same final drop as its parent
and calls close via 0x64dfe78. The name at writer+24 reaches 0x1570bf0
through 0x64e10a0. This binds both cleanup copies independently of
addresses masked during comparison. See also the [foundation stream
release](../RE-001-node115-foundation-stream-release/README.md).

## Rust reconstruction

[The probe](probe.rs) connects the recovered DbKind gate to the existing
DailyLiner and native shard leases. It supplies the profile, home, clock and
random word. The type parameters preserve the observed empty tree strides.
The [buffer probe](buffer.rs) isolates the optional buffered file. In the
combined build its drop takes 125 bytes against 103. Only the isolated
build reproduces that function. Conversely the combined build supplies
the registration cleanup. No single executable match is claimed.

[The verifier](verify_writer.py) decodes complete target FDEs and compares
complete live object functions. For the six matches only four-byte PLT32
and GOTPCREL operands with addend −4 are masked. Rebuilt symbols, target
destinations, slots and imports are checked independently. The six functions
total 546 rust-core bytes, 437 equal raw. All 546 one-bit changes are rejected,
including 120 changes inside relocations. [Records](records.json) retain the
target bytes, [object bytes](rebuilt.hex) offsets, operands and failed comparisons.

The isolated 442-byte BufWriter drop also matches the previously counted
RPC dependency outside its relocations. The EVM copy measures 482 bytes.
The linked Registration method measures 434 against 347. The six later
route releases compare a sentinel and take 158 against 153 bytes. The
present writer takes 282 against 360. These misses, the complete constructors,
transitive data, unwind metadata, original type names, flush timing and
whole-ELF identity remain open. No first-party or milestone credit.

## Evidence

Change types: non-ui

Test results: Two independent target directories on Linux x86-64, Rust
1.95.0 release ThinLTO with overflow checks, jemalloc, Capstone 5.0.7.
Both runs reproduced the two executable digests and the same records.

Proof of change: All three RPC tables test disabled profiles, first open
on drop, nonempty daily file preservation, append and name reuse. Accounts,
contracts, storage and explorer create no writer. Replacing the hourly
leaf with a directory forces an open failure at drop. The probe catches
that panic, checks the reference count and reopens the same name. These
are synthetic, private files and databases.

Runtime logs: [Offline checks](validation.txt). Run from the root with
cached dependencies and the same native archives as the loaded table probe.

```sh
export ROCKSDB_LIB_DIR=$(realpath work/target/pr-merger-1-w2-rdb/release/build/librocksdb-sys-*/out)
export SNAPPY_LIB_DIR="$ROCKSDB_LIB_DIR" BZIP2_SYS_STATIC=0 TMPDIR=/dev/shm
p=research/work-items/RE-009-node115-route-writer-release
bash "$p/check.sh"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

check.sh compares the regenerated records.json with legacy symbol hashes
(`17h<16 hex>E`) and `.llvm.<N>` suffixes normalized. The probe's first-party
crates are path dependencies outside this packet's workspace, so Cargo derives
those hashes from the absolute checkout path and they differ between clones.
Every other field and rebuilt.hex must match exactly; `--write` leaves the
files unchanged when only those hashes differ.
