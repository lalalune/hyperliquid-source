# RE-001 #3929 · HPACK Huffman tables and zmij STATIC_DATA

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates. Discovery base b27db0c71e9ce7aa2e50279d6622ca97916b9fd7.
Can the three previously identified objects be independently placed
from the code windows, and can the encoder predict even the decoder's
error flags?

## Observations

[Compiled sections](compiled.bin) and [field records](records.json)
are in increasing target VA order. The .rodata VAs equal file offsets.
The [replay](replay.py) checks the registered FDEs and the original
unlinked code for differences outside actual four-byte object fields,
then decodes all table LEAs with Capstone. Each reference uses PC32
with addend -4. Add the signed displacement to the end of the LEA.

| Target start | Bytes | Consumer | LEA sites |
| --- | ---: | --- | --- |
| 0x487490 | 4,112 | 0x179d760 | 0x179d788, 0x179d7ae |
| 0x4884a0 | 65,536 | 0x179d5b0 | 0x179d604, 0x179d678, 0x179d6d1 |
| 0x950b00 | 17,152 | 0x5d0e4c0 | 0x5d0e4fd |

The [h2 proof](../RE-002-node115-dep-vendored-crates-h2-proof/README.md)
established both table hashes. Use its locked-archive probe for the
two complete data sections. The probe emits 278 and 422 bytes of code
respectively. The separate registered ThinLTO consumers are 412 and
426 bytes. Each registered comparison still has forty different
bytes inside displacements. This packet makes no code claim.

Independently derive all 4,096 transitions from the 257 compiled
encoder pairs. Lexicographically sorting all proper binary code
prefixes gives the numbering of the 256 states. Append four bits
most significant first, restarting at the root when a symbol completes.
Ordinary rows encode next state, emitted byte or zero, flags and six
zero padding bytes. Flag 2 marks emission. Flag 1 describes a nonempty
suffix of at most seven ones. EOS sets flag 4 with zero state and byte.
The all-ones suffix test still applies after consuming EOS. Treating
every EOS as flag 4 misses exactly three flags out of fifteen at
byte offsets 64761, 65017 and 65529. They are 5 for states 252, 253
and 255 with nibble 15. This explains the observed bits without
assuming that a decoder needs the low bit on an error path.

The [zmij study](../RE-002-node115-zmij-source-link/README.md)
located STATIC_DATA. In the action build the 945-byte unlinked
formatter has the same SHA-256 as wave3 census record 421.
Its PC32 field at +64 names the complete 17,152-byte input section.
The registered formatter is raw equal, including the LEA
`4c8d35fc25c4fa` at 0x5d0e4fd.

## Reproduce

Use Linux x86-64 rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools
and Capstone 5.0.7. Run from the repository root. Use build 0 of
the [dispatch packet](../RE-001-node115-rust-dispatch-rodata/README.md)
and the h2 0.3.26 and bytes 1.11.1 archives from the locked cache.
The h2 build uses rustc -O with overflow checks. The archive hashes
and build results are in the [log](offline.log). Registration used
--register then make catalogue. No captured code runs.

```sh
p=research/work-items/RE-001-node115-huffman-zmij-rodata
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-i3929-h2-tracing-log-census/harness/Cargo.toml
out=work/dispatch-build
bash research/work-items/RE-001-node115-rust-dispatch-rodata/build.sh "$out"
python3 -B "$p/replay.py" "$out" >"$out/vendor.log"
cmp "$p/offline.log" "$out/vendor.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

All 86,800 data bytes match without masks. One-byte shifts and first,
middle and final bit corruptions fail for each section. [h2 license](LICENSE-h2)
and [zmij license](../RE-002-node115-zmij-source-link/LICENSE-MIT).
The linker layout, source edits, helper equivalence and dynamic
behavior are unresolved. No gate change. Next compare the static
header strings behind the HPACK table lookup.
