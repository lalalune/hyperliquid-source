# RE-009 · Native block point and range read lifetimes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
The [independent Rust driver](probe.rs) joins the existing
[key and admission reconstruction](../RE-009-node115-block-table-keys/README.md)
to the [offline RocksDB implementation](../../../src/node115-db/rocksdb-checkpoint/lib.rs).

## What the reads own

At 0x2698f54, the point caller loads the reference-counted handle from
table +0x18 and advances 16 bytes to the payload. The caller at 0x2698f77
passes the owned key to 0x2a0d810. This helper loads a pointer at +0x30
from the payload. In the scan, 0x26980b8 loads the same handle from
table +0x18, and 0x26980c5 takes the pointer at +0x40 directly. The two
effective addresses agree. This constrains the DB field without requiring
a complete DB layout.

The point helper constructs read options through 0x64e61a0. The call
through 0x64e6f60 has the argument layout of rocksdb_get_pinned. On normal
return the options have already been released at 0x2a0d9ed. The caller
can still read the pin at 0x2698fae, pass the borrowed bytes to 0x26985d0
and release the pin at 0x2698ff2 or 0x2699065. Exceptional cleanup at
0x26990bc uses the same release slot. The matching ReadOptions destructor
on the helper's unwind path independently verifies the release operand.

The scan creates the iterator at 0x26980cc. The temporary options pointer
is at rsp+0x140, then the live iterator holds the options pointer at
rsp+0x100 and native cursor at rsp+0x108. The cleanup at 0x269852a passes
rsp+0xd0. Its matched destructor releases +0x38, then +0x30, then drops
the optional buffers. This agrees with the normal releases at 0x2698462
and 0x269846d. The construction failure path at 0x269854b passes
rsp+0x110 to a destructor that releases the options alone.

| Operation | Slot | Linked address |
| --- | --- | --- |
| Create read options | 0x64e61a0 | 0x5d34c90 |
| Get pin | 0x64e6f60 | 0x5d34e40 |
| Pin data | 0x64e61b0 | 0x5d35050 |
| Release pin | 0x64e61b8 | 0x5d35010 |
| Create cursor | 0x64e5bb8 | 0x5d34520 |
| Destroy cursor | 0x64e50a8 | 0x5d347e0 |
| Destroy read options | 0x64e5b88 | 0x5d34d20 |

The operation names follow the published Rust binding, argument order and
call sequences. The verifier binds each observed slot and decoded indirect
call to the digest. For unequal Rust bodies, the operation pairs are
semantic evidence only. No C++ body identity is claimed.

## Whole-function comparisons

| Start | Role | Rebuilt / target | Raw equal | Result |
| --- | --- | --- | --- | --- |
| 0x2698f40 | Point read | 143 / 394 | Unaligned | Excluded |
| 0x2698000 | Scan | 1,194 / 1,484 | Unaligned | Excluded |
| 0x2a0d810 | get_pinned | 498 / 576 | Unaligned | Excluded |
| 0x29edc80 | Point read options drop | 93 / 93 | 81 | Match |
| 0x26ac0f0 | Raw iterator drop | 103 / 103 | 87 | Match |
| 0x2437f20 | Scan read options drop | 93 / 93 | 81 | Match |

The current probe holds the Rpc handle through the
[owned open](../RE-009-node115-owned-native-open/README.md). The change
to the 80-byte DB moved four scan operands one byte earlier. All three
cleanup comparisons still reproduce.

The two ReadOptions targets are separate FDEs and share a rebuilt function.
Both are reached through the specified caller operands. Only the ten
four-byte compiler GOTPCREL fields with addend −4 are masked across the
three matching targets. All 249 other bytes agree. Only 289 dependency
bytes are credited. [Records](records.json) and [raw bodies](rebuilt.hex)
retain the negative results as well. The verifier resolves complete
compiler labels before omitting unstable ThinLTO suffixes and anonymous
hashes in displayed names. A separate experiment adding an explicit
get_pinned_opt call caused the scan path to refer to a shorter 58-byte
destructor. The comparison rejected it. See the [earlier trials](initial-validation.txt).

## Evidence

Change types: non-ui

Test results: Rust 1.95.0, ThinLTO with overflow checks, Capstone 5.0.7,
Linux x86-64. Two offline target directories reproduced all six comparisons,
33 rejected operand mutations and three rejected entry mutations each.

Proof of change: A real Rpc database populated with a synthetic prefix
and a one-byte value codec agrees with the ordered fixture on twelve point
queries and 1,728 scans. The scans include both directions, inverted
ranges, singleton ranges, zero and unbounded limits, malformed keys and
a rejected value. Explicit expected rows cross 255 to 256. An outstanding
pin retains its original byte after a write while a fresh read sees the
replacement. This tests independent code on a private database only.
The real block prefix, wire codec, native read failures, concurrency,
task runtime and full component identity remain unresolved.

Runtime logs: [Offline builds and comparisons](validation.txt). No captured
node or visor execution. The builds used the same cached RocksDB 8.1.1
and Snappy archives as the [checkpoint run](../RE-009-node115-rocksdb-checkpoint-properties/README.md).
The Rust driver calls the published rocksdb 0.21.0 binding.

From the repository root with dependencies cached, run

```sh
set -e
a=research/work-items/RE-009-node115-native-block-reads
bash "$a/check.sh"
(cd "$a" && sha256sum -c MANIFEST.sha256)
```

### Checkout-path sensitivity (2026-12-17)

The lock gains the vendored snap 1.1.1 and twox-hash 2.1.5 path packages
of node115-db (offline `cargo metadata`, no registry change), so
`--locked` builds again. check.sh compares the regenerated records.json with
legacy symbol hashes (`17h<16 hex>E`) and `.llvm.<N>` suffixes normalized.
The first-party crates are path dependencies outside this packet's
workspace, so Cargo derives those hashes from the absolute checkout path.

The same sources and lock also compile get_pinned differently by checkout
path. Rust 1.95.0 with the same target directory gives two results:

| Checkout | get_pinned / 0x2a0d810 | Operation offsets | ReadOptions drop call |
| --- | --- | --- | --- |
| `work/d6/nbr-bisect` copy, two original trees | 498 / 576 B | 35, 94, 425 | 486 |
| `/home/user/w6`, `work/d6/alt-clone` copy | 573 / 576 B | 45, 110, 476 | 561 |

In the first case, all six comparisons and the 36 rejected mutations
reproduce. rebuilt.hex is byte-identical, and records.json differs only
in 15 symbol hashes. In the second case, verify_reads.py stops at the
fixed caller offset 486 (line 105). Point (143 B) and scan (1,194 B) are
byte-identical in both. Apart from relocation fields and shifted
displacements, the 573-byte body differs from the 576-byte #115 body only
around the memcpy call at 0x2a0d97c (slot 0x64df508). #115
keeps the new allocation in rbx (`mov rbx, rax` at 0x2a0d970) and copies
it to r14 after the call (`mov r14, rbx` at 0x2a0d982). The rebuilt body
moves it to r14 just before the call, so later displacements shift by 3.
Both variants remain unequal to #115 and excluded. Only the three
destructor matches are credited.
