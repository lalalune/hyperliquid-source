# RE-009 • Lifetime of an owned database directory

Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
This follows the previously opaque 48 bytes in
[the path scan](../RE-009-owned-db-home-path-scan-115/README.md).

## Observations and interpretation

At 0x1696370 the directory constructor passes the name OwnedDbDir and
the path slice through 0x64e11e0. The callee 0x1560e30 locks the byte at
0x64ffe60, formats two Display arguments separated by :: using 0x440f12
and calls 0x153a130 with 0x64ffe68. A matching key returns 1 at 0x153a213,
while a fresh insertion clears eax at 0x153a277. The former takes the
0x1560ece branch to unlock and panic with the path argument and the
template at 0x43777f (base/src/singleton_set.rs, line 12). The latter
copies the path into an owned String, stores the namespace slice at
+0x18 and clears byte +0x28. The meaning of that final byte is unknown.

The caller moves the original path and the registration into an 88-byte
allocation. The two initial reference counts and drop layout agree with
Arc. At 0x169678c cleanup first forces the build-mode cell documented in
[RE-005](../RE-005-node115-build-mode-arg-selection/README.md), then frees
the original path and calls 0x1570bf0 on the registration at +0x28.
The latter recreates the same key, locks the same byte and uses 0x153aa70
on the same tree. A missing key takes 0x1570c78 to a panic using the
full key at base/src/singleton_set.rs line 46. The enclosed path copy
is freed after that call returns. The tree insert and remove identities
also have independent sysroot comparisons in RE-002-node115-thinlto-wave3-census.

The implementation in `src/node115-db/src/owned_db_home` models exclusive
ownership of a rendered UTF-8 path within the process, released at last
strong drop. It performs no filesystem canonicalization or OS locking.
The independent snapshot reader opens existing fixture paths without
acquiring mutable ownership. The storage crate uses a standard Mutex
and a unit-valued BTreeMap. The comparison harness builds the same
directory and registration files with parking_lot 0.12.5 to reproduce
the one-byte lock operations. That version is a build choice. The local
build-mode cell implements the observed argument transform for this
use only. Sharing across a linked node and exact initializer code remain open.

## Whole-function comparisons

records.json contains raw target bytes, source offsets into rebuilt.hex,
hashes, Rust symbols and relocation records. The verifier follows actual
caller operands, checks static tables and source locations and uses the
full ELF FDE and Rust FUNC extents. Only four-byte ET_REL PC32, PLT32
and GOTPCREL fields are masked. The addend is -4 except -3 for the
needle's second byte at constructor offset 0xcb.

| Address | Role | Rebuilt / target bytes | Raw equal bytes |
| --- | --- | ---: | ---: |
| 0x16961b0 | Directory constructor | 1401 / 1401 | 1280 |
| 0x1696190 | String Display | 20 / 20 | 16 |
| 0x1696870 | SIMD candidate check | 241 / 241 | 241 |
| 0x1696730 | Registration drop glue | 79 / 79 | 63 |
| 0x1696780 | ArcInner drop glue | 219 / 231 | unequal extents |
| 0x1560e30 | Acquire | 455 / 442 | unequal extents |
| 0x1570bf0 | Release | 352 / 347 | unequal extents |
| 0x153a130 | Tree insertion | 666 / 359 | unequal extents |
| 0x153aa70 | Tree removal | 471 / 314 | unequal extents |

The first four have no differences outside relocations. Only the
constructor adds first-party storage coverage. The two newly registered
dependency ranges add 99 bytes. The SIMD helper was already covered.
The rebuilt ArcInner cleanup uses a common epilogue in place of the
target's tail jump. Other builds varying inlining, LTO or codegen units
did not close all five gaps. Unequal pairs receive no masks or credit.
Panic source coordinates, unwind metadata, transitive callees and linked
layout are outside this comparison. The full storage identity gate stays open.

## Reproduce

Run in a fresh directory from the repository root. The only executable
invoked after compilation is the new synthetic fixture.

```sh
set -e
q=research/work-items/RE-009-node115-owned-dir-lifetime
t=$(mktemp -d "$PWD/work/owner.XXXXXXXX")
RUSTFLAGS='-C save-temps' CARGO_TARGET_DIR="$t" cargo +1.95.0 build --offline --locked --release --manifest-path "$q/Cargo.toml"
"$t/release/dir-lifetime"
python3 -B "$q/compare_owner.py" "$t/release/deps"
for flag in '' --release; do
  cargo +1.95.0 test --offline --locked $flag --manifest-path src/node115-db/Cargo.toml
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, ThinLTO, overflow checks, Python
3.14.10. All 27 database tests passed in both profiles. The static verifier
rejected 12 mutated decisions or operands and four changed entry opcodes.

Proof of change: Duplicate paths panic even while only a clone holds the
directory. After the final strong drop a new owner succeeds with a weak
reference still outstanding. Two simultaneous acquisitions admit one owner.
Every substring position at nine lengths around the search boundaries is
paired with a one-byte near miss.

Runtime logs: [Object checks and ownership tests](validation.txt) and
[complete offline tests](../RE-009-node115-db-shard-guards/validation.txt).
