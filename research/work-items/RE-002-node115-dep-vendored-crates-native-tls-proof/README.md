# RE-002 #3929 · native-tls trust initialization on node #115

Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Source and limits

[Vendor inventory](../RE-002-node115-vendor-inventory/inventory.json) lists
only src/imp/openssl.rs for native-tls. [Build provenance](../RE-002-build-provenance/provenance-115.json)
also leaves the version null. The absolute z_vendor path has no fork
suffix. Among nine pinned crates.io archives 0.2.10 through 0.2.18, only
**0.2.12** places the call_once token for openssl_probe::init_ssl_cert_env_vars
at 90:10. Versions 10 and 11 have it at 93:10. Versions 13 through 18
lack that statement. In particular the [OpenSSL connector probe](../RE-002-node115-openssl-connector-link/probe/Cargo.toml)
uses 0.2.14, whose connector builds SSL first and consults a lazy probe
result. Its pin cannot establish this node dependency. This finding leaves
the earlier OpenSSL comparisons and Tokio connector comparisons intact.

0.2.12 is a source candidate. Local edits, untested releases, features,
private callers' identities, build flags and the original lock remain open.
Under the probe profile the named constructor spans 1,674 bytes against
1,297 in the capture (+377). No constructor match or cause inferred.
The initial uncast function item retained no native_tls symbols. The
function pointer probe retains the builder without running it.

## Observations and interpretation

Three direct calls at 0x158d276, 0x15a03af and 0x15a697f each load
separate stack addresses into RDI and RSI and read back through the
first stack offset. The log records their enclosing FDEs and offsets.
The verifier checks PC-relative .eh_frame starts and ranges directly
and decodes from the starts. No claim of exhaustive callers or reachability.

At 0x475c2e0 the word at 0x64fdc18 gates a slow path at 0x475c749.
R8 receives 0x64960b8, a relative relocation to 0x44057f followed by
length 67 and coordinates 90,10. RCX receives 0x64960d0. After calling
0x5c87d50 the path rejoins at 0x475c302 before the imported TLS_method
(slot 0x64eb0c0) and the prior OpenSSL window 0x5babea0 via 0x64eb0c8.
This ordering supports native_tls::imp::TlsConnector::new and init_trust.

The rebuild independently supplies the named ONCE static, same
coordinates and corresponding RCX table. Coordinator candidates under
vendored-crates, absent from the inspected coverage windows, are

| Node FDE | table offset | raw equal | excluded disp32 starts |
|---|---:|---:|---|
| 0x475c800..0x475c822 | 32 | 22/34 | 16,24,30 |
| 0x475c830..0x475c84f | 24 | 19/31 | 13,21,27 |

Both clear a captured byte and branch on its old value. All 41 remaining
bytes agree including branch polarity and local offsets. Each RIP-relative
triple leads to a tail dispatch, location and failure dispatch. The probe
names try_init_openssl_env_vars and Option unwrap_failed. Node destinations
are slot 0x64eb108 to 0x5bae120, data 0x64960f8 and slot 0x64df830 to
0x1680c10. The first helper passes SSL_CERT_FILE and SSL_CERT_DIR to a
common callee. This supports the trust initialization interpretation.
Helper equivalence, location contents for the failure path, runtime effects,
external binding and independent link placement remain unproved.
No relocation bytes credited, no whole-ELF or gate change.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, rustc 1.95.0 (59807616e), system OpenSSL 3.0.13.
  The script derives the existing probe manifest and lock with only the
  native-tls pin and checksum changed. ThinLTO, opt-level 3, overflow
  checks, jemalloc 0.6.0, openssl 0.10.73, openssl-sys 0.9.109,
  openssl-probe 0.1.6. Published sources retain upstream terms.
- Proof of change: replay below from repository root. For a cold cache
  supply --fetch once to both rebuild.sh and verify.py for pinned inputs.
  The offline run uses cached archives in work/tls and Cargo's cache.
- Runtime logs: [static comparison](offline.log) includes four rejected
  one-bit edits to conditional jumps and RIP-relative dispatch offsets.
  Neither ELF was executed. Toolchain or link layout changes can alter
  raw agreement. The verifier requires Python 3.11+, Capstone and pyelftools.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-native-tls-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/rebuild.sh"
python3 "$p/verify.py" > work/tls/replay.log
diff -u "$p/offline.log" work/tls/replay.log
```
