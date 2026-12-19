# RE-012 #3911 · IP alert configuration writer

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses throughout. Rechecked on 99ca2fd252. Static inspection
and offline Rust builds only. The driver retains function addresses and is
never executed.

## Evidence

The caller FDE 0x477dea0..0x477e298 passes rsp+64, r14, r15 and rbp
at 0x477df22..0x477df30 to 0x4773b90. The writer retains rcx in rbx
and passes it to the staged write via r8 at 0x4773de3. It bypasses
serialization for /dev/null and checks the extension with 0x159fca0.
For the JSON branch it allocates 128 bytes, prepares a two-space indent
and calls 0x4783f20 at 0x4773da2. The JSON serializer and the named
MessagePack branch reference the same 27-byte key at 0x7e1c4f.
See [full bodies, RELAs and edges](records.json),
[compiled serializer](rebuilt.bin) and [repeat log](offline.log).

The [earlier IP savep probe](../RE-012-i3911-a-savep/README.md) built
a 1,482-byte parent. This experiment uses the same lock, reader type and
production savep from src/net-utils/src/rate_config/file.rs, with two
additional serialization roots in roots.rs. Sample is a compile-only
second user of named encoding. The driver also retains a pretty writer
taking a serializer reference. Neither root is evidence of an extra
node entry point. The callback control keeps the original FnOnce
parameter. The direct build specializes that call to the same stage
boundary, carrying the caller location through a track_caller wrapper.
This is an inference about the ABI. The model does not implement native
directory creation or publication.

| Complete FDE | Native | Rebuilt | Raw equal | Outside RELAs |
| --- | ---: | ---: | ---: | ---: |
| AlertConfig pretty serialization 0x4783f20..0x4784126 | 518 | 518 | 482 | 474/474 |
| savep 0x4773b90..0x4773eee | 862 | 862 | 761 | 748/782 |
| same writer with callback | 862 | 855 | unaligned | unaligned |

Only the first row is registered. It covers one STT_FUNC. The exclusions
are 11 four-byte object PC32, PLT32 and GOTPCREL fields with addend -4.
Every field is checked against its expected target, including four calls
to 0x4787e90, memcpy, the key, the member writer and the two depth overflow
paths. The serde_json source Locations agree at lines 2022 and 2032,
column 9. The paths differ. Both FDEs have matching CFI instructions
apart from the separately compared address fields, and the serializer
has no LSDA. The checker rejects one low-bit flip at every serializer
byte including the four bytes of each displacement. The reserve helper
also compares outside relocations and already has dependency coverage.
The member writer at 0x4777cc0 remains 1,262 vs 1,241 bytes. See its
[earlier behavior study](../transport-alert-config-json-115/README.md).

## Remaining differences

The 34 residual parent byte positions all lie between offsets 317 and
359. Node loads the u64 at 0x4773ccd before the map-length call. The
rebuild loads it after that call's error branch. Its displacement is at
+331 vs native +335. The checker records this correspondence for call
attribution only. There is no realignment in the byte score. The LSDA
call-site ranges differ accordingly. At 0x4773cf2 the target skips the
key for flag zero, while the rebuild skips it for any value other than
one. These agree on boolean inputs only. The callback control references
a constant Location instead of forwarding rcx. The diagnostic adapters
and MessagePack helpers from this build also have residuals recorded
in the parent bindings. No vtable or whole-ELF equivalence, network
behavior, original build graph or identity gate is claimed. Next isolate
the shared member encoder and check the register and buffer growth
differences at 0x4777cc0.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0 (LLVM 22.1.2).
build.py specifies the locked offline dependency build, eight codegen
units, ThinLTO, overflow checks, opt-level 3 and jemalloc. Run at the
checkout root with fresh output directories.

```sh
d=research/work-items/RE-012-i3911-alert-writer
w=work/alert-writer
for run in first second; do python3 -B "$d/build.py" "$w/$run"; done
python3 -B "$d/check.py" "$w" >"$w/offline.log"
diff -u "$d/offline.log" "$w/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_transport_a_savep_115.py -v
CARGO_TARGET_DIR="$PWD/$w/rust" cargo +1.95.0 test -j4 --offline --locked --manifest-path src/net-utils/Cargo.toml --features rate-files --lib rate_config
python3 -B tools/byte_window_overlaps.py
```

The two Python controls and nine rate configuration tests passed. To
repeat registration, pass --register to check.py and run make catalogue.
The existing channel-forwarder registration function writes the transport
shard and pins the two generated evidence files.
