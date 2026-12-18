# RE-002 #11388 #3929 · Two Hyper HTTP/1 read paths

Foundation / vendored-crates on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6fbce5931b. The [reader](../RE-002-h1-read-cleanup) and
[forced read](../RE-002-h1-force-drain) packets left the second pair
out because the error cleanup and I/O destinations were different.
Can two independently retained TLS client roots explain those edges
and the 2,006-byte caller?

## Observations

[twins.py](twins.py) compares complete .text FDEs to STT_FUNC sections.
The library and binary retain separate request paths. The probe ELF
contains distinct linked method addresses, reached by separate rel32
calls. In the 12-unit build the library methods at 0x18d0b0 and
0x18d540 both call the library reader and cleanup. The binary methods
at 0x221460 and 0x2218f0 call 0x245bf0 and 0x21e060 respectively
for their reader and cleanup. The linked addresses here are probe VAs.

| Node VA interval | Method | Root CGUs | Raw equal | Fixed equal | RELA fields | LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 0x2afe4c0..0x2afe941 | maybe_notify | 12 | 978/1153 | 977/977 | 44 | 80 |
| 0x2afe950..0x2afeaff | force_io_read | 12 | 364/431 | 363/363 | 17 | 32 |
| 0x2aff2e0..0x2affab6 | poll_read_body | 4 | 1782/2006 | 1778/1778 | 57 | 92 |

Only four-byte PC32, PLT32 and GOTPCREL fields are masked. No placement.
CFI agrees after removing zero padding. LSDA bytes agree for the object
section lengths at each target FDE's pointer. A shifted target, a flipped
first bit and removal of the first relocation each fail.

* In maybe_notify, fields +78 and +1135 identify Buffered::poll_read_from_io
  and io::Error drop. In force_io_read the corresponding fields are +21
  and +413. Both resolve to 0x2e29a10 and 0x2ab0780. The 12-unit build
  qualifies the entire referenced bodies, 853/969 and 189/209 raw equal
  with all fixed bytes equal. The other pair at 0x172a140 and 0x172a5d0
  simultaneously qualifies with its own references to 0x175bc10 and
  0x17263b0. The 2,009-byte poll at 0x172aad0 also qualifies in this build.
* At 0x2aff2e0 the call at +205 recurses. The E8 at +1626 selects
  0x2afe4c0. Both four and two units give the same qualifying 2,006-byte
  body and matching maybe_notify. Four units qualify the decoder at
  0x2e2b790 (7945), 0x2affc30 (583), 0x231e050 (142) and 0x2aa1130 (54).
  Error drop at 0x2ab0780 is 173 vs 209. Two units qualify the error
  drop but give 7938 and 127 for the decoder and reserve helper.
  Both have 925 vs 969 for the reader behind maybe_notify. Twelve units
  give 2009 vs 2006 at this poll. No single tested build closes all edges.
* Three units reproduce the two original failed candidate hashes.
  The only fixed differences are +1130 and +408. Both objects use MOV
  (opcode 8b) for the cleanup argument where the target uses LEA (8d).
  At 12 units both use LEA. The corresponding drops at three units
  have 206 vs 209 bytes. Each pair is measured in two Cargo directories.

## Interpretation and limits

The [library](../RE-002-hyper-body-pair/lib.rs) and [binary](main.rs)
use Hyper 0.14.16 and hyper-tls 0.5.0 under the same feature set.
The build context changes the cleanup code. The two physical instances
are supported by the object definitions, linked addresses and callee
edges. Neither the identity of the actual root crates nor their exact
CGU counts follows. The two existing failed rows are replaced in place
with prior_candidate retained. Only the 2,006-byte caller is new.
No additional credit for earlier rows, twins, helpers or sysroot code.
CIE, LSDA boundaries, remaining data, indirect calls, recursive
identities, original fork revision and final link remain unresolved.

## Reproduction

Run from the repository root with a fresh work/i27twinread and locked
cached dependencies. [build.sh](build.sh) uses the [ThinLTO profile](../RE-002-hyper-remote-poll/probe.toml),
a renamed harness, the late URI patch configuration, and hyper/stream.
Only static object and ELF inspection follows compilation. Versions and
comparison results are in [offline.log](offline.log). [records.json](records.json)
and [bodies.bin](bodies.bin) retain the negative cases and both roots.

```sh
t=research/work-items/RE-002-hyper-twin-read
(cd "$t" && sha256sum -c MANIFEST.sha256)
python3 "$t/twins.py" --replay
bash "$t/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, capstone, elftools;print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum -c "$t/inputs.sha256"
python3 "$t/twins.py"
python3 "$t/register.py"
python3 -m unittest tests.test_audit_i3929_harness_same_extent_census_115
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

For regeneration use twins.py --write, register.py --apply and make catalogue.
