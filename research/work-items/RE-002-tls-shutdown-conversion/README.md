# RE-002 #11387 #3929 · Which TLS shutdown uses the shared SSL error conversion?

Foundation, vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference a2810ac4bb. ELF virtual addresses throughout. Static ELF analysis
and compilation only. Neither the target nor either probe was executed.

## Observation

The [previous comparison](../RE-002-tls-openssl-read/README.md) held
0x17259c0 because its 182-byte error constructor had 20 fixed differences.
With the same dependency versions, retaining a TCP TLS read and the two
error constructors in [an upstream rlib](conversion.rs) reproduces the
caller, shutdown, short read and all six distinct supporting Rust bodies
in a single ThinLTO build. The two rlibs and driver model code generation.
The node's original crate partition remains unknown.

[records.json](records.json) preserves the FDEs, raw hashes, symbols,
field offsets, destinations, CFI, LSDA and differences. [shutdown.bin](shutdown.bin)
is the complete unlinked STT_FUNC. The only replacement is the HSE2
entry for 0x17259c0..0x1725b0f, from 245 to 313 raw equal bytes of 335,
and 244 to 311 equal bytes of 311 outside relocations. No added extent.
The mask covers four bytes at each of +22, +69, +136, +180, +211 and
+326, GOTPCREL except for PLT32 at +69 and +180. No operand substitution.
CFI matches after trailing zero padding. Shutdown has no LSDA.

| Path | Complete FDE start | Raw equal bytes |
| --- | --- | ---: |
| tokio-native-tls with_context, E8 at 0x17033b4 to shutdown | 0x1703390 | 146/191 |
| native-tls TlsStream::shutdown | 0x17259c0 | 313/335 |
| OpenSSL read_uninit, called at 0x170357d | 0x16d5070 | 644/672 |
| Shared make_error | 0x16d4f20 | 281/325 |
| Shared Error::new via GOT 0x64e21d8 | 0x5d00970 | 150/182 |
| Shutdown drop | 0x17263b0 | 189/209 |
| Read drop | 0x16ce230 | 186/206 |
| Context Error::kind | 0x16fcc10 | 184/192 |
| Context drop | 0x1704360 | 186/206 |

All nine qualify outside their own object fields. The same compiler
symbols reach both shared helpers. The [prior independent link](../RE-002-node115-openssl-io-link/README.md)
covers the constructor's vtable and allocation paths. The context LSDA
matches. In both linked probes and the target, SSL_shutdown, SSL_read_ex
and SSL_get_rbio require libssl.so.3 and BIO_get_data requires
libcrypto.so.3, all at OPENSSL_3.0.0. The context's unwind PLT stub at
0x63f0a50 jumps through 0x64ee178 to _Unwind_Resume from libgcc_s.so.1
at GCC_3.0. These checks establish five versioned import requirements.

## Controls and limits

Removing the conversion rlib and its retention call preserves the root
bytes but changes 20 fixed bytes in Error::new, including branches at
+27 and +62 and cleanup ordering. The control constructor qualifies at
0x15ea120. Applying the split build to the other shutdown at 0x15d1880
also gives 313/335 raw, yet its make_error at 0x14cdba0 and Error::new
at 0x15ea120 miss 15 and 20 fixed bytes respectively. Its 0x15dd590
drop requires 173 bytes against 209 emitted. Neither this twin nor
supporting bodies receive credit. The replay rejects a shifted target,
all 311 single fixed-byte bit flips and all six individual field omissions.

The two allocator calls resolve to 0x635de30. Its implementation, deeper
helper/data and vtable closure in this build, CIEs, final link placement,
the exact fork graph, DSO patch versions and runtime behavior remain open.
No gate change. Next test whether the conversion split preserves the
handshake and the TLS write path together.

## Reproduce

From repository root on Linux x86-64 with the locked dependencies cached,
OpenSSL 3 development files, rustc 1.95.0 (59807616e), Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. [build.sh](build.sh) reuses the
[Hyper probe](../RE-002-i3929-hyper-fork-tls-tracing-log-census/harness)
and [Cargo.lock](Cargo.lock). Hyper 0.14.16 with stream, hyper-tls 0.5.0,
tokio-native-tls 0.3.1, native-tls 0.2.14, openssl 0.10.73 and
tikv-jemallocator 0.6.0. Release opt-level 3, overflow checks, ThinLTO,
1 conversion unit and 16 units each for stream and driver. Both target
directories share generated source paths because changing those paths
changed LLVM symbol suffixes. The [log](offline.log) lists address,
source and target lengths, raw equal count, qualification and first
fixed differences. Only the selected records and section must repeat.

The import `slot` numbers in records.json are GOT addresses of the probe binary,
so they follow the link host. They were recorded again on 2026-12-22; bodies,
relocations, helpers and the log did not change.

```sh
set -e
p=research/work-items/RE-002-tls-shutdown-conversion
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 "$p/replay.py" >work/tls-shutdown-115/replay
diff -u "$p/offline.log" work/tls-shutdown-115/replay
python3 "$p/register.py"
```
