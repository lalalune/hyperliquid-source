# RE-002 · Rust OpenSSL connector, BIO and X.509

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [body image](linked-code.bin) covers 32 complete FDEs with 7,181
raw matching bytes. Twenty rows upgrade earlier relocation-bearing
sections. Twelve new rows extend the measured denominator by 1,219
bytes. Eight earlier exact bodies and 328 bytes of linker alignment
receive no new credit. They are included in the
[9,984-byte concatenation](linked-text.bin) of six separate text runs.

| First | Stop, exclusive | FDEs | Bytes | Padding |
| --- | --- | ---: | ---: | ---: |
| 0x5bab2a0 | 0x5bac890 | 22 | 5,616 | 183 |
| 0x5bac9b0 | 0x5bacee0 | 4 | 1,328 | 30 |
| 0x5bad270 | 0x5bad840 | 4 | 1,488 | 42 |
| 0x5bad960 | 0x5badef0 | 7 | 1,424 | 50 |
| 0x5bae100 | 0x5bae120 | 1 | 32 | 13 |
| 0x5baec70 | 0x5baecd0 | 2 | 96 | 10 |

## Source build

The [locked connector probe](probe/src/main.rs) and
[second probe](probe/src/bin/check509.rs) use the same Rust 1.95.0
ThinLTO settings as the earlier [error probe](../RE-002-node115-openssl-error-link/README.md).
The connector keeps the SSL context setup and hostname method.
The second probe retains X509VerifyResult formatting and the fallible
stream BIO callbacks. A Cursor variant omitted retriable_error.
The compiled probes and the captured node were never run.

* Rust openssl 0.10.73 retains its [license](../RE-002-node115-openssl-error-link/OPENSSL-LICENSE)
  and [Apache terms](../RE-002-node115-openssl-error-link/LICENSE-APACHE).
  The new lock uses [openssl-sys](OPENSSL-SYS-LICENSE-MIT) 0.9.109,
  matching the vendor record at lib.rs 145:14. The 0.9.118 source in
  the earlier build locates that call at 180:14. This is compatible
  source evidence. Multiple older releases share the same line.
* once_cell 1.21.4 retains its [MIT](ONCE-CELL-LICENSE-MIT) or
  [Apache-2.0](ONCE-CELL-LICENSE-APACHE) terms. Additional archive
  checksums are in [Cargo.lock](probe/Cargo.lock). Rust keeps its
  original terms. The historical Cargo graph, concrete types of
  shared glue and original host library file identities remain open.
* The Arch Linux OpenSSL headers are from the signed 3.6.5-1 package.
  The signature and package digest check, build results and raw
  comparison hashes are in [offline.log](offline.log), with local
  source paths abbreviated. Dynamic calls use the target's ELF import
  table. No external shared library bytes receive credit here.

## Placement and controls

[The verifier](rebuild.py) reuses the
[parking_lot and runtime proof](../RE-002-node115-parking-lot-link/README.md)
for the BSS boundary, earlier allocator helpers and sysroot sections.
It checks the full unwind ranges, each unlinked section associated with
an upgraded record, all source fields and each independently aligned
run. The [report](linked-comparison.json) includes 272 individual
one-byte shifts on the 32 matches, 40 more shifts on previously exact
records, and 15 swaps or alternate positions.

* Five complete sections independently identify the openssl-sys INIT
  word among 86 aligned occurrences of the four-byte static initializer.
  Each linked result uses the four other FDEs for the selection. The
  report retains all 425 rejected trial hashes. SESSION_CTX_INDEX is
  the 16-byte BSS cell immediately before the aligned parking_lot_core
  NUM_THREADS anchor. Moving it eight bytes fails.
* Source locations, section order and RELATIVE pointers establish
  adjacent vtables and small wrappers. The two CString constructors
  share a shape. Their distinct Rust argument types and section order
  determine which of two GOT addresses belongs to the string input.
  The other slot fails both affected methods.
* The literal run across the SSL, X.509, connector and error objects
  disambiguates three panic strings and two copies of the Utf8Error
  names. The separate SSL error block distinguishes the two OpenSSL
  error strings. Compiler four- and eight-byte mergeable words use
  bounded aligned pool searches. A disjoint sysroot iterator FDE
  selects one of two byte-class tables and exactly one of 4,264 NUL
  positions for the empty string. Only the complete linked iterator
  is tested. No target instruction operand is used to supply a field.
* The [two rebuilt jump tables](jump-tables.bin) total 528 bytes.
  The SSL error formatter contributes six fields. The BIO retry
  classification contributes 126. All case targets are internal and
  all 132 single-case shifts fail. No additional body credit is taken.
* The 901-byte Error::Display at 0x5bacee0 has a finite match after
  testing two UpperHex aliases. Its GOT spelling is unresolved by
  independent evidence, so the body is excluded. Three pointed-to
  helpers have different extents from the probe at 0x5bac890,
  0x5bad840 and 0x5badef0. Their mismatch lengths and hashes are
  preserved separately.

## Reproduction

Run from the checkout with the cached locked crates, GNU as, rust-lld,
Rust 1.95.0 and Python with pyelftools 0.33. The two builds have
separate Cargo targets. The verifier also checks the associated
registry snapshot and probe lock. The OpenSSL package is an external
build input and is not redistributed.

```sh
p=research/work-items/RE-002-node115-openssl-connector-link
base=research/work-items/RE-002-node115-tokio-runtime-link
d="$(mktemp -d)"
pkg=/var/cache/pacman/pkg/openssl-3.6.5-1-x86_64.pkg.tar.zst
echo "be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc  $pkg" | sha256sum -c -
gpg --batch --dearmor --output "$d/arch.gpg" /usr/share/pacman/keyrings/archlinux.gpg
gpgv --keyring "$d/arch.gpg" "$pkg.sig" "$pkg"
bsdtar -xf "$pkg" -C "$d" usr/include usr/lib
export OPENSSL_DIR="$d/usr" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
CARGO_TARGET_DIR="$d/runtime" bash "$base/compile.sh"
CARGO_TARGET_DIR="$d/openssl" bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$d/runtime" --ssl-dir "$d/openssl" --registry "$d/base.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
