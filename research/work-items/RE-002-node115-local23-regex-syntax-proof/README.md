# RE-002 #3929 · Regex syntax at the RocksDB binding boundary

Vendored-crates, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `ab5ab1cd752a69267468105365b65860bedcd530`.

## What the parser establishes

In `src/node115-db/vendor`, librocksdb-sys-0.11.0+8.1.1/build.rs
requests a type blocklist for max_align_t during regeneration.
bindgen-0.65.1/regex_set.rs wraps the item as `^(max_align_t)$`
before RxSet::new. Its ir/item.rs tests type names. The candidate
source route runs through regex-1.13.2/src/regexset/string.rs,
src/builders.rs (build_many_string) and regex-automata-0.4.19/src/meta/regex.rs
(AST parse followed by HIR translation).

The independent probe builds regex-syntax-0.8.12 directly (MIT OR
Apache-2.0, edition 2021, std only). Its parser.rs gives an anchored
concat with capture 1 containing exactly one literal. Thus the type filter
cannot select rocksdb_writebatch_t. Substituting that type in the pattern
still parses and fails the retention check. The checked-in GNU bindings
contain the opaque type and the declaration `rocksdb_writebatch_count(*mut rocksdb_writebatch_t) -> libc::c_int`.

The default GNU Linux x86-64 branch with ROCKSDB_INCLUDE_DIR unset copies
the bindings and returns before regeneration. The local node115-db lock
has no regex-syntax entry. Neither the path prefix nor the contiguous
256-byte rank array was found anywhere in #115. Those limited negative
tests cannot exclude build-host use, different representations or dead
code elimination. The probe tests syntax only. No target regex-syntax
version, resolved Cargo chain or use of bindgen by the original builder
is established.

## New consumer binding and corrected field interpretation

The [record-write packet](../RE-001-record-write-caller-115/README.md)
describes the 0x5fbb000 read as a key string size. The observed load is
a **serialized WriteBatch record count**. This identification joins
three caller gates to the two tail jumps and an independent pair of
sequence accesses. Existing native windows and earlier delete studies
supply leads. No new byte coverage is claimed.

All addresses are unrebased ELF VAs. RELA 0x152a00 puts the load base
plus 0x5d34a40 in slot 0x64e96b8. The C entry jumps to 0x5fbb010,
which jumps to 0x5fbb000. Assuming SysV AMD64, RDI survives both jumps.
The getter loads a pointer from batch+0x40 then a dword at pointer+8.
0x5fbbc30 writes ESI there. 0x5fbbc40 and 0x5fbbc50 read and write
a qword at pointer+0. This is the 12-byte sequence/count header in
rocksdb/db/write_batch.cc and write_batch_internal.h. db/c.cc wraps
WriteBatch as the first member. The +8 offset is relative to its data
buffer. A count increment alone provides no evidence for string growth.

Every FF 15 disp32 site in .text addressing this slot has the following
local data flow. RBX goes into RDI, TEST EAX,EAX gates a JE, and the
fallthrough forwards RBX in RDX to 0x3d5eba0.

| Count call | Zero skips to | Nonzero call |
|---|---|---|
| 0x3d4c3c0 | 0x3d4c3f8 | 0x3d4c3da |
| 0x3d4c5fb | 0x3d4c630 | 0x3d4c613 |
| 0x3d4c73d | 0x3d4c775 | 0x3d4c757 |

This agrees with rocksdb-0.21.0/src/write_batch.rs len and is_empty.
Zero testing cannot distinguish signedness or recover the original cast.
The scan excludes other calling forms. The verifier checks nine FDE
ranges using their CIE PC-relative signed four-byte encoding, and hashes
both sides of six prior GCC linked windows independently. All 66 bytes
agree without masks. Changing the getter displacement to +4 or TEST EAX
to TEST AL in memory independently fails the semantic checks. The latter
would incorrectly treat count 256 as empty. No captured code ran.

## Offline replay

Tested on macOS arm64 with Python 3.12.14, pyelftools 0.33 and installed
rustc +1.95.0. Run from the repository root with work/ present and the
prior RE-002-node115-rocksdb-snappy-text-tail/linked-code.bin materialized.
Only the host probe executes. Temporary compilation outputs stay under work/.

```sh
python3 -B research/work-items/RE-002-node115-local23-regex-syntax-proof/verify.py >work/recheck
diff -u research/work-items/RE-002-node115-local23-regex-syntax-proof/offline.log work/recheck
(cd research/work-items/RE-002-node115-local23-regex-syntax-proof && shasum -a 256 -c MANIFEST.sha256)
```

No gate change or full build claim. The remaining provenance question is
whether original host build records show regeneration and a resolved
parser dependency. The consumer ABI alone cannot answer it.
