# RE-001 #3906 Foundation · UTF-8 pseudo-header transfer

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 7f21f18d2f99514a8d8d5c84635931ecb883bada.
The parent packet left scheme as a dispatch marker and omitted the other
lengths. The independent MIT Rust write_text_header in
src/node115-three-digit-decimal/lib.rs now projects four complete normal
value decisions into a caller-provided field span. The old seven-byte
dispatch API stays intact. Cargo.lock and the core-only graph are unchanged.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 and binutils 2.42
run the following. Only compiled reconstructions and synthetic probes run.
Temporary outputs go under work/. Test timings can vary.

    p=research/work-items/RE-001-node115-part-foundation-47-proof/text-values
    set -o pipefail
    bash "$p/replay.sh" | sed 's/ *$//'
    python3 "$p/../verify.py"

## Evidence

- Change types: non-ui
- Test results: Four existing tests passed. Each of debug and optimized
  probes compared 262176 values (all two-byte strings plus eight boundary
  cases per arm), 31 changed names and four null-first-word controls. The
  optimized scheme tag 4 to 5 mutant failed the field comparison.
- Proof of change: See the ELF VA observations below and probe.rs for
  byte-for-byte checks of all 65 output bytes on value cases. The prior
  replay also passed its 4608 name and 1000 decimal cases and retained
  the negative 85 target versus 93 compiled byte status leaf result.
- Runtime logs: offline.txt includes hashes, four readelf FDE ranges,
  signed table bytes, selected instructions, relocation and probe results.

## Observations and interpretation

Within 0x17985c0..0x1798ad5, after the colon check, signed dwords relative
to 0x486238 indexed by length minus five take lengths 5, 7, 9 and 10 to
0x179860f, 0x17987cc, 0x1798739 and 0x179884e. The compared names,
direct calls and DL immediates in the selected paths are

| Name | Call VA | Destination | Tag |
| --- | --- | --- | --- |
| :path | 0x1798652 | 0x1798c00 | 5 |
| :scheme | 0x17989f2 | 0x1798c00 | 4 |
| :protocol | 0x17987a4 | 0x17a0950 | 6 |
| :authority | 0x17988c3 | 0x1798c00 | 2 |

Both helpers pass descriptor +8 and +16 through the RIP-relative slot
0x64dfca8 at 0x1798c22 and 0x17a0975. Its RELATIVE addend resolves to
0x16815e0, the [prior validator](../../RE-012-utf8-admission-115/README.md).
Return discriminant 1 triggers indirect cleanup and a zero first word.
On success the first helper copies two 16-byte spans. Protocol reassembles
the same four words for a nonzero first word. Both converge in the caller
on a zero test, with zero taking 0x1798a58 (byte 7 at +0 and 8 at +64).
Otherwise +8..+23 are copied and 0x1798675 stores the first and last
qwords and tag at +64. No URI grammar check appears on these paths.

## Limits

The projection uses core UTF-8 checking against the separately compiled
node115-utf8-admission reconstruction as oracle. The descriptor is opaque
and assumed to describe the supplied span. Zero first word is a synthetic
branch control, not a claim of reachable native input. No ownership,
indirect destructor, unwind, pointer validity, native ABI or full header
parser claim. No compiled identity comparison for this projection, masks,
new registration or gate. Next resolve the method call slot at 0x64e24c8.
