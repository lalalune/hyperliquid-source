# RE-005 #3912 · Which string writer serves trailingStop, SetBole and VoteGlobalAction?

Worker A, action-wire. Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `c46f43fc0e5afb0a7209083e0039c82aabd73194`.
Static ELF VAs, end exclusive. No execution or signing.

## Evidence

- Change types: non-ui
- Test results: [Validation log](validation.log) covers two Rust builds, archived and rebuilt replay and corruption controls.
- Proof of change: [Raw object](unit.hex) and [records](records.json) place 34 ELF fields and reproduce 1,954/1,954 bytes in two existing dependency windows with no masks.
- Runtime logs: [Offline output](validation.log) includes the exact target, environment, commands and hashes.

The local progress table has 4,503 action-wire windows. The seed list is empty.
The two rows in `research/byte-windows/fp-action-wire.json` are attributed to
foundation / vendored-crates and still say caller not established. Both reuse
[RE-010](../RE-010-alt-action-serializers/) offset 261257. The [px return
study](../RE-005-i3912-pretty-trailing-stop/px-return/) already decoded the
first copy. Its data symbol and overflow alias remained open. The [SetBole](../RE-005-i3912-set-bole-pretty/)
and [vote](../RE-005-i3912-vote-pretty/) caller objects had 695- and 731-byte
Text helper candidates for the second copy. Those mismatches stand.

| Writer range | FDE | Rust object equal | After placement | Reserve | Escape | Location |
|---|---|---:|---:|---|---|---|
| 0x4598b80..0x4598f51 | 0xed6fb0 | 911/977 | 977/977 | 0x43bd910 | 0x46708b0 | 0x6493878 |
| 0x532af80..0x532b351 | 0xf6b814 | 920/977 | 977/977 | 0x5963a10 | 0x50a3510 | 0x64a8078 |

From the three prior Rust callers, applying PLT32 at offsets 865, 953
and 3242 reproduces the five-byte transfers at 0x46d44f0 (px, first
copy), 0x53abfa8 (f, second) and 0x53be719 (ZZ, second). The last two
are tail jumps. Two further target tails at 0x46b6d6d and 0x46babad
pass f and ZZ to the first copy. All five pass the key slice in RSI/RDX
and words from +16/+24 in RCX/R8. These support shared string serialization.
Nominal source types and the two lower callers' full identities remain open.

## Implementation and comparison

[build.sh](build.sh) uses the existing RE-010 harness lock with one offline
Cargo job. [variant.rs](variant.rs) adds a generic wrapper to a temporary
copy of vendored serde_json 1.0.154. The probe retains three keys and two
reserve widths. Forced inlining of newtype and escaped-string wrappers,
outlined string contents, four probe codegen units and ThinLTO give the
same unlinked writer bytes as RE-010. An exploratory one-unit direct
wrapper gave 936 bytes. No cropping or padding. These are build choices,
not recovered compiler settings. The two recorded runs rebuilt the
serializer and probe separately with shared locked dependencies and
produced identical whole writer objects. Replay compares code, relocation
roles, data and unwind bytes independent of local symbol hash suffixes.

Each adjacent FDE pair independently witnesses the five bindings. Records
give the first instruction VA, bytes and count per role. Neither writer's
own displacements supply placement values. The checker applies S+A-P
using 13 PLT32, three GOTPCREL and one PC32 per writer, all addends -4.
The linked RE-002 reserve, escape and panic_fmt bodies are rechecked.
The compiler's 24-byte location has a nested pointer to the 59-byte
ser.rs path at 0x449ad3, line 2022 column 9. The remap uses the target
path literal. The pointer is checked via RELATIVE. Slot 0x64df508 imports
memcpy. Slot 0x64df520 resolves to 0x1681da0. Rust 1.95.0 libcore defines
distinct panic_const_add_overflow and overflow_panic::add sections with
identical bytes and relocation tuples. Both reproduce that 25-byte body
with the addition message and panic_fmt slot 0x64df6b8. Original symbol
choice remains indistinguishable. The CIE and both 76-byte FDEs match
after placing the CIE and initial PC references.

## Reproduce

From root with Bash, Python 3.14, Capstone 5.0.7, GNU binutils 2.47 and
Rust 1.95.0 for x86_64-unknown-linux-gnu. The first replay needs only the
archived probe object and installed sysroot. The second writes under
`work/i3912-pair-a/`. The coordinator owns repository-wide checks.
Live PR state was unavailable offline. No submission or registry edits.

```sh
set -euo pipefail
d=research/work-items/RE-005-node115-i3912-pair-a
sha256sum artifacts/node/115/hl-node
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" | cmp - "$d/records.json"
bash "$d/build.sh"
python3 -B "$d/verify.py" --builds | cmp - "$d/records.json"
```

## Results and limitations

Before placement, zero raw-equal and two relocation-only windows. After
placement both are byte equal. Each rejects 909 fixed-byte mutations,
68 nonzero placeholder edits, 17 wrong bindings and both one-byte shifts.
All five altered transfers miss their destinations. No new interval,
first-party byte credit, full link, runtime behavior or gate is claimed.

[The parent](../RE-005-node115-m-action-wire-a/) at 0x46d4190 still matches
1,534/2,667 raw. Its 1,133 unequal offsets include 900 outside the 61
object fields. This diagnostic cannot normalize shifted operands. At +1080
the node loads capacity then compares RSI with R12 (`498b374c39e6`).
Rust compares memory directly (`4d3927`). Next isolate the borrow of the
writer through the pct indentation loop and check that load and its
full-buffer edge together.
