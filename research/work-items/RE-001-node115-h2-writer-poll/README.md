# RE-001 #3929 · h2 client Connection poll at 0x16ea7c0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `176dfdc5d162e2c15c84becfad9f9660fd36fe20`. Foundation allocation,
dependency `vendored-crates`. Does the S3 residual reached by both branches of
the Either poll use the h2 client future, and which object does it shut down?

## Observations

The empty-attribution S3 row with FDE offset 0x195698 covers ELF VAs
[0x16ea7c0, 0x16ee627), file offset 0x16e97c0. The two direct calls at
0x175510c and 0x175513a lie inside [0x17550f0, 0x175531f).
The target computes r12+0x48 at +693, spills it at rsp+0x680, reloads
it into rdi at +847 and calls 0x1761760 at +858. That callee calls
0x1760d70 at 0x176176a. See the FramedWrite shutdown comparison
in RE-002-i3929-zforks-vendor-peer-relocations and the flush comparison
in RE-001-node115-tls-client-flush. Only the poll body receives credit here.

Two separate builds yielded the same STT_FUNC, raw bytes, fields and
unwind comparison. The symbol is the Future implementation for
h2::client::Connection. The h2 0.3.26 connection.rs closing branch
calls codec.shutdown, which forwards to framed_write().shutdown.
The writer offset and the call through to flush support this interpretation.
The enclosing caller's generic parameters remain ambiguous.

## Implementation and comparison

The MIT h2 0.3.26 crate comes from the checksum-verified locked archive.
The scratch copy gets one inline(never) attribute on FramedWrite::shutdown.
The existing TLS-only client probe uses the Hyper 0.14.16 fork and
field-order patches. Making its two TLS entry points generic over an
unused type instantiated as () moves monomorphization into the binary
crate. These are probe choices. Production build flags and private fork
contents remain unknown.

| Probe with 5 client and 8 h2 codegen units | Bytes | Outside-field differences |
| --- | ---: | --- |
| Original TLS-only client | 15,959 | Unequal extent, passes r12 to Codec::shutdown |
| Writer inline(never) alone | 15,975 | 42 beginning at +858, GOT call |
| Codec inline(always) alone | 15,975 | 84 beginning at +615, address calculation order |
| Generic entries and writer inline(never) | 15,975 | 0 |

One complete FDE compared, zero raw-equal bodies, one relocation-qualified.
14,718 raw-equal bytes and 14,687/14,687 equal outside 322 four-byte
object RELA fields (93 PC32, 57 PLT32, 172 GOTPCREL). No other masks.
`census.json` records both byte streams, all raw differences, operands,
125 distinct target destinations, call sites and exception data.
The CIE, CFA program and LSDA comparison passes without trimming padding.

The three table bases at 0x47d1b4, 0x47d1c4 and 0x47d1e8 use 4, 9 and 4
signed entries. All 17 compiler relocations agree with the target switch
offsets and land on instructions in the FDE. Nineteen distinct Location
records agree on path suffix, line and column, including connection.rs
265:13 and 294:21. Source path prefixes and lengths may differ.
The verifier checks literal contents, 17 tables of pointers or vtable
records including their fixed bytes and function destinations, the
StreamId formatter address, GOT bindings, memcpy import and direct targets.
The address checks use #115 placements. They do not predict a link or
prove each helper, tracing static or method implementation. The local
shutdown helper itself is 162 bytes versus 158 on target.

## Reproduce

From the repository root with two fresh output directories, cached
dependencies, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and rustc
1.95.0 (59807616e, LLVM 22.1.2). Cargo uses locked offline release
ThinLTO, overflow checks, saved objects and four jobs. Neither the probe
nor the captured node is run.

```sh
p=research/work-items/RE-001-node115-h2-writer-poll
bash "$p/build.sh" work/i148/b
bash "$p/build.sh" work/i148/c
python3 -B "$p/census.py" work/i148/b work/i148/c
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The comparison rejects a shortened range and five stable byte mutations.
A flipped bit in each of the 322 fields still passes the masked comparison
and fails its destination check. The stored log and manifest pin the
output. No identity or other gate change. Next check whether the separate
Hyper ClientTask poll at 0x173be30 uses the same generic instantiation.
