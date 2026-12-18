# RE-001 #3906 · EvmUserState map readers

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline ed2bfce7868aaaf3193e11f0ea0d2368cb45553c. Static only.
Can one 56-byte pair model reproduce the object, array and byte visitors
that share builder 0x2da1b00?

## Evidence

Each row is a complete half-open .eh_frame range in ELF virtual addresses
with an equal-length post-ThinLTO STT_FUNC. The [foundation allocation](../RE-001-node115-foundation-owner-evidence/functions.tsv)
identifies all four by the duplicate key reference. The dispatcher column
gives the caller FDE start and direct call instruction.

| Access | Dispatcher / call | Target extent | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| JSON object | 0x2d6ab80 / 0x2d6adb5 | 0x27c94d0..0x27c97c3 | 718/755 | 715/715 |
| Copied bytes | 0x18c08a0 / 0x18c0d98 | 0x27d36e0..0x27d39a7 | 664/711 | 663/663 |
| MessagePack array | 0x18c08a0 / 0x18c0a83 | 0x27dd4c0..0x27dd7a4 | 701/740 | 700/700 |
| JSON array | 0x2d6ab80 / 0x2d6ac71 | 0x280eed0..0x280f0c8 | 474/504 | 472/472 |

The JSON value reader 0x1dbab50 and tuple reader 0x1dd2b70 call
0x1f16c30 at 0x1dbabdd and 0x1dd2ded. The latter decoder loads
vtable 0x6425e50 at 0x1f1748a. Its first method references
`struct EvmUserState`. The MessagePack tuple reader 0x1993300
calls 0x18f40c0 at 0x19937e9. Both value decoders reference the
one-byte field names g, t, b and T on duplicate-field paths
(0x1f174b1..0x1f174d3 and 0x18f554f..0x18f5571).

The comparison at 0x27dd4d9 caps the initial allocation at 0x4924
rows, floor(1 MiB / 56). At 0x27dd4f2 the multiply uses 0x38.
The builder compares adjacent keys in 16-byte and 4-byte chunks at
0x2da1b49..0x2da1b64, advances 56 bytes, and tests for a duplicate.
The visitors reference `duplicate key` at 0x5f7454. This supports
a 20-byte address key. The [Rust probe](src/lib.rs) uses the
[existing visitor](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs)
with a User newtype and the [order harness](../RE-008-alt-order-tuple-decoders/harness/l/src/lib.rs)
Address and Time types. Field types, defaults and wire order remain
layout hypotheses.

## Implementation and comparison

Two builds in separate target directories reproduce the same [body pool](bodies.bin) and
[census](census.json). Four distinct functions, zero raw-identical,
four relocation-qualified, zero unmatched. Of 2,710 bytes, 2,557
agree raw and 2,550/2,550 agree outside 40 four-byte PC32, PLT32
or GOTPCREL fields with addend -4. The [verifier](compare.py)
checks each destination, GOT pointee, count overflow Location,
unwind PLT and JUMP_SLOT. All four FDE instruction streams and 92
LSDA bytes agree. An opcode flip fails the comparison. A redirected
growth call passes the byte mask and fails the destination check.

Both JSON input models produce the same four visitor bodies. The
1,005-byte element reader at 0x1dd2b70 distinguishes them. With
SliceRead, 890/897 bytes outside relocations agree. Seven accesses
use offsets 0x38 and 0x39 instead of 0x48 and 0x49. StrRead adds
an &str under raw_value in [serde_json](../../../src/node-runtime/vendor/serde_json-1.0.154/src/read.rs).
That model gives 901/1,005 raw and 897/897 outside relocations.
This supports the StrRead layout on this path.

The same builds match the called symbols at 0x1db9350, 0x285f6c0,
0x1dbab50, 0x26482a0 and 0x1993300 outside relocation fields.
See [offline.log](offline.log) for sizes, hashes, raw counts and
the control differences. These checks compare the specific referenced
symbols with census operand checks. They give no additional registrations.
The called builder symbol is 760 bytes against 441 at 0x2da1b00.
This mismatch remains open for this source model.

## Reproduce

From the repository root on Linux x86-64 with the locked offline
dependencies, binutils and pyelftools. The script compiles with
rustc 1.95.0, opt-level 3, overflow checks, ThinLTO and 16 codegen
units. Neither probe nor target is executed.

```sh
p=research/work-items/RE-001-node115-evm-user-map-27c94d0
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
for a in 27dd4c0 2da1b00 1f1748a 1dd2b70; do
  objdump -d -M intel --start-address=0x$a --stop-address=$((0x$a+512)) artifacts/node/115/hl-node
done
```

To regenerate, run `python3 "$p/compare.py" "$deps" --write` with
the default build's release/deps directory before compiling the
slice control. Register with the census command using --register
in place of --verify, then make catalogue and python3 tools/byte_window_overlaps.py.

No gate change. Full value decoder identity, transitive destinations,
dynamic binding, CIE and personality, complete vtables and whole-component
identity remain open. Next compare the builder's tree promotion path at
the 64-row threshold with the separate [bulk model](../RE-001-node115-alt-l1map-bulk/README.md).
