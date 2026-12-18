# RE-002 #11387 #3929 · Which OpenSSL release fits the TLS read path?

Foundation / vendored-crates, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c5ea6f6edc. All addresses are ELF virtual addresses with exclusive
ends. Static analysis and compilation only.

## Evidence

One lock with openssl 0.10.73 and native-tls 0.2.14 qualifies four
previously unmatched functions. The earlier [TLS replay](../RE-001-i11387-r6w16-tls-version-evidence/README.md)
identified a reordered MOVD in handshake and a direct call in shutdown.
Here the compiler emits the MOVD at +223 and the indirect call at +134.
In the two read_uninit functions it emits indirect calls at +519 and +563. The prior
candidates had 10, 67, 34 and 35 differing bytes outside their fields,
respectively. Registration preserves them in their existing HSE entries.

| Function | Complete FDE | Direct call site | Raw equal | Fixed equal | Fields |
|---|---|---|---:|---:|---:|
| openssl SslStream::read_uninit | 0x16d5070..0x16d5310 | 0x170357d | 644/672 | 644/644 | 7 |
| native-tls imp::TlsStream::shutdown | 0x15d1880..0x15d19cf | 0x15d27fb | 313/335 | 311/311 | 6 |
| native-tls MidHandshakeTlsStream::handshake | 0x1725b10..0x1725c44 | 0x17060f1 | 292/308 | 292/292 | 4 |
| openssl SslStream::read_uninit | 0x14cdcf0..0x14cdfc5 | 0x15d2501 | 693/725 | 693/693 | 8 |

[compare_tls.py](compare_tls.py) decodes each call from its caller FDE
start and checks its E8 displacement. [Records](records.json) preserve
the object symbols, target hashes, unwind records, call bytes and every
field. [ssl73.bin](ssl73.bin) holds the short read, held shutdown
and handshake in that order. [split.bin](split.bin) holds the long read
and another shutdown. [inner.bin](inner.bin) is the selected shutdown.
The only masked bytes are the 25 four-byte PLT32 and
GOTPCREL fields in the objects. No target operands are inserted.
CFI agrees after trailing zero padding. None of the roots has an LSDA.
The [reader comparator](../RE-002-h1-reader-import/reader.py) rejects
a one-byte boundary shift, a first-bit flip and omission of the first
relocation on every positive root.

## Implementation and comparison

[build.sh](build.sh) uses the existing Hyper 0.14.16 / hyper-tls 0.5.0
[probe](../RE-002-i3929-hyper-fork-tls-tracing-log-census/harness)
with hyper/stream, tokio-native-tls 0.3.1, openssl-sys 0.9.118,
overflow checks, release ThinLTO and a root codegen-unit sweep. The table uses
16 units for the short read and handshake, 14 for the long read and 3
for shutdown. These are separate build hypotheses. Two target
directories produce identical selected results per configuration.
The locks and concatenated sections have hashes in [offline.log](offline.log).

* At 16 units, changing only openssl to 0.10.82 (which drops its once_cell edge)
  gives a [932-byte read](v14.bin). Both public native-tls wrappers still
  qualify at 0x17259c0 and 0x1725b10. Handshake's direct edge at +69 reaches 0x16d5310. This
  OpenSSL helper changes from 638 qualifying bytes to 657.
* With 0.10.82 and native-tls 0.2.18 the [public wrapper bodies](v18.bin)
  are 5 and 82 bytes, and read stays at 932. The lock also changes
  openssl-probe and Apple dependencies. This does not isolate a source
  edit or exclude other partitions of 0.2.18.
* With the positive lock and eight root codegen units, none of the
  three selected symbols has a standalone definition in the 16 final
  root library and binary objects. This is a bounded absence check.

## Bindings and limitations

The short read calls make_error at 0x16d4f20 and an error drop at
0x16ce230. Both qualify. Its indirect Error::new at 0x5d00970 has 20
fixed differences. The long read and selected shutdown call the same
qualifying make_error at 0x14cdba0 and Error::new at 0x15ea120. Their
respective drops qualify at 0x14c4d00 and 0x15dd590. The five external
OpenSSL names agree with dynamic imports. The allocator fields resolve
to 0x635de30, whose body is unchecked here.

The call at 0x17033b4 reaches 0x17259c0. The 16-unit public shutdown
there, the 14-unit public shutdown and the three-unit implementation
all have the same unlinked bytes. At 16 units the 0x17259c0 comparison
has a qualifying drop at 0x17263b0 and make_error at 0x16d4f20, but
the same Error::new failure as the short read. Applying that build to
0x15d1880 instead fails make_error by 15 fixed bytes and the drop by
extent (209 vs 173). At 14 units only the drop still fails. Select
0x15d1880 at three units for its three qualifying helpers. Keep
0x17259c0 uncredited.

The four roots have 1,942/2,040 raw and 1,940/1,940 fixed bytes equal.
No helper, alternate build, twin or gate credit. Caller bodies, CIEs,
recursive helper closure, final link placement and the exact fork graph
remain open. Next isolate the 20 fixed differences in the short read's
error constructor with the 16-unit wrapper retained.

## Reproduce

From the repository root on Linux x86-64 with cached dependencies,
fresh work/i21{v14,v18,ssl73,tls8} and GNU find. Cargo may reuse compiled
dependencies in work/ha and work/hb. The probe binaries are never run.

```sh
p=research/work-items/RE-002-tls-openssl-read
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, elftools, capstone; print(sys.version.split()[0], elftools.__version__, capstone.__version__)'
python3 "$p/compare_tls.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Regenerate the comparison with `compare_tls.py --write`. Registration
uses `register.py --apply` followed by `make catalogue`.
