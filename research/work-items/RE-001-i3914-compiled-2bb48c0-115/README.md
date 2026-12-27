# RE-001 #3914 · Compiled reserve lookup at 0x2bb48c0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [inventory](../RE-001-node115-l1-shared-binary-inventory/undecided.tsv)
leaves ownership between l1-shared and exchange undecided. Identity stays open.

## Result

The [caller harness](../RE-010-i3919-lending-attempt-callers/harness/)
leaves one attempt opaque. [plain.rs](plain.rs) adapts its MIT capped
attempt to the [forwarded key](../RE-001-i3914-115-2bb48c0/) in a scratch
copy. The caller's relocation at +0x137 selects the compiled retry body.
The target call at 0x2762116 goes to the 2,515-byte extent
[0x2bb48c0, 0x2bb5293).

| Build | Body bytes | Raw equal | Object relocation bytes | Equal outside |
|---|---:|---:|---:|---:|
| [Original](baseline.log) | 908 | unequal extents | — | — |
| [Candidate](candidate.log) | 2,515 | 1,936 | 116 | 1,930 / 2,399 |

The full comparison uses fixed offsets and excludes only four bytes per
object PC32, PLT32 or GOTPCREL field (29 fields). There are **469 differences**
outside these fields. Both 774-byte callers and the 2,435-byte capped sibling
retain zero differences outside relocations. Both logs include raw body hex.

## What the build establishes

* The two bytes called Skips in the caller model are consistent with the
  existing pair of Level values. Capture +0x58 is compared with 2 and 0,
  which rules out treating it as a Rust bool for this selection. When enabled,
  these select 90% and 95% respectively. The object constants equal the
  16 bytes at 0x453510 and 0x454e30. The second byte feeds the class and
  the applied level. Names and enum domains remain inferred. The closure
  borrows the pair after capturing time, address, token and operation.
* Both builds of the lookup (candidate and target) load the key at capture
  +0x30 and collection at +0x20. The key spills to stack +0x10 in the
  candidate and +0x18 in #115. It is reloaded for lookup and again for the
  outgoing record at stack +0x68. R15 supplies the collection at record
  +0x10. RSI is restored separately. The apply call is at +0x4e2 in both.
* The existing L1Map<u64, Reserve> produces two direct search relocations.
  Following each symbol within this build gives **146/146 raw bytes** at
  0x35bf460 (tree) and **308/308** at 0x4556410 (ring), without relocations.
  The tree call occurs at +0x3cd versus target +0x3d3. The ring call at
  +0x405 lines up. From +0x400 through the carry branch, ending before
  +0x455, all 81 bytes outside its displacement agree, including the
  unsigned length bound, wrap, 184-byte stride and loads at +0x18/+0x20.
  These are existing helpers, with no additional function credit.

The limit branch schedules a spill differently and the maximum call also
comes six bytes early. No shift or stack normalization. A guarded match
trial gave 2,566 bytes and a copied-pair trial with a named limits record
gave 2,510. The harness retains stand-ins including max_amount and accrue.
No linked placement, complete call/data or vtable closure, unwind verdict,
runtime, ownership, whole-ELF or gate claim.

## Replay

From repository root, using macOS, installed rustup 1.95.0 with Linux x86-64
std, Python 3.12, pyelftools 0.33 and Capstone 5.0.7. Tested against
`3a2ab957b183a2955a8848616ff36a956d078d9c`. Caller harness unchanged at
`8bf9867cbffe32a5f335b85e251438a00fc1a71a`.

```sh
set -eo pipefail
export PATH=/opt/homebrew/opt/rustup/bin:$PATH
P=research/work-items/RE-001-i3914-compiled-2bb48c0-115
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
for mode in baseline candidate; do
  python3 -I "$P/verify.py" "$mode" | diff -u "$P/$mode.log" -
done
```

[verify.py](verify.py) builds the existing three local packages offline
with one Cargo job, release thin LTO, overflow checks, feature apart and
import limit 50. [collect.sh](collect.sh) retains pre-link objects only.
Four bit flips exercise the length displacement, stride, outgoing key slot
and collection slot. The last two also fail the decoded operand checks.
