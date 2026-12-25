# RE-002 #3929 | Testing the alloy-eip2124 ForkHash candidate in #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `60f37a3dbb139b1a97a439870818732b3143ad35`. Scope is this packet only.

## Finding

The CRC call at 0x63079a7 consumes the gzip magic bytes. This rules out
attributing that update to the vendored ForkHash genesis or fork-number
operation. The existing RE-002-node115-zlib-crc32-table finding located
the table and two loads of its address. This check independently generates
the table and adds the wrapper ABI, direct caller census and input binding.

## Source comparison

Under `src/node115-db/vendor/`, the MIT OR Apache-2.0
`alloy-eip2124-0.2.0/Cargo.toml` declares crc 3. The re-export in
`alloy-eips-2.1.1/src/eip2124.rs` and that package's bundled lock select
the comparison inputs. The enclosing node115-db Cargo.lock has no
alloy-eip2124 package entry. No build or target version follows from vendoring.

In `alloy-eip2124-0.2.0/src/forkid.rs` lines 19–52 the initial input is a
B256 and each addition supplies a big-endian u64. The four output bytes
are big-endian. The crc-3.4.0 default Table<1> with u32 elements uses
a reflected byte index and a right shift by eight. An independent row
generator and Python binascii agree on all three source vectors at lines
447–461. The complete 1,024-byte little-endian row is absent from the
ELF. Widening each entry to eight bytes gives one occurrence at 0x986340.

## Target observations and interpretation

The verifier reads seven .eh_frame records with the shared zR CIE at
0xca6ed8, decodes the signed PC-relative starts and checks that linear
decoding consumes each full range. A separate bytewise .text search for
E8/E9 rel32 edges to both entries agrees with the decoded sites. The 26
calls to 0x63055c0 group into five ranges with counts 1, 3, 1, 9 and 12.
The only such edge to 0x6305410 is the wrapper tail jump after zero
extending EDX. Both the bulk and tail loops use scale-eight qword lookups.
The null RSI branch returns zero.

Under the SysV AMD64 convention, 0x630716d compares R14 to 0x8b1f and
the equal branch reaches 0x6307966. Both paths around the optional
[r15+0x38] initialization converge on zeroing the three arguments.
0x630798a calls the wrapper with (0, NULL, 0). Its return becomes RDI
for 0x63079a7, with RSI pointing to the little-endian word 1f 8b on the
stack and EDX set to two. Both returns go to [r15+0x20]. The magic
comparison and exact checksum input support gzip header processing.
Changing the length to eight and separately redirecting the second call
one byte into the wrapper each failed the decoded instruction check in
a private copy, independently of the pristine ELF digest check.

Other callers' payloads remain unclassified. Direct edges and the absence
of literal absolute pointers cannot exclude indirect calls, transformed
tables, inlining or dead code elimination. No positive #115 ForkHash
consumer, crate identity, feature set or version is established. No
catalogue byte comparison, normalization, execution or gate credit.

## Offline replay

Tested with Python 3.12.14, Capstone 5.0.7 and pyelftools 0.33.
From the repository root with work/ present, run

```sh
P=research/work-items/RE-002-node115-local23-alloy-eip2124-proof
python3 -B "$P/verify.py" >work/recheck
diff -u "$P/offline.log" work/recheck
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```
