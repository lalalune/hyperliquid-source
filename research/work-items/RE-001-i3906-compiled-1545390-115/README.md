# RE-001 #3906 | Compiling the hourly count at 0x1545390

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source 3a2ab957b183a2955a8848616ff36a956d078d9c, checked against
8bf9867cbffe32a5f335b85e251438a00fc1a71a. MIT experiment, static only.

## Result

The [inventory](../RE-001-node115-foundation-binary-inventory/inventory.tsv)
and [unwind replay](../RE-001-i3906-115-1545390/README.md) bound the operation
under 0x154c0c0 to ELF VAs [0x1545390, 0x15458f1), FDE 0x104fbe8.
Offsets below are relative to that entry or the start of the object symbol.
[Raw log](offline.log) includes complete bodies, relocations, LSDA bytes,
decoded rows and the two full lists of differing offsets.

| Build | Bytes | Raw same offsets | Same offsets outside common fields |
|---|---:|---:|---:|
| Archived form rebuilt | 1352 | 135 | 131 |
| Borrow site until hour returns | 1362 | 137 | 132 |
| Also use or_insert_with for date | 1364 | 136 | 135 |
| Vectorizer alone on archived form | 1378 | 146 | 138 |
| Borrow, lazy date and vectorizer | 1378 | 205 | 183 |

The target has 1377 bytes. Missing bytes count as unequal and excess bytes
remain length failures. No shifts or realignment. The last column excludes
the union of all five objects' four-byte relocation fields and the target's
RIP-relative displacements and direct call immediate, leaving 1223 target
positions. Restricting that union to target, baseline and final object
leaves 1283 positions and raises equality from 133 to 190. These diagnostics
give no window credit. Matching length alone would hide the difference
between the two 1378-byte builds.

* The target calls the hour helper at +0x72 before loading the site.
  The new object calls at +0x6a and reads one qword at site +16 into r8
  at +0x7a. Like the target's load into rbx at +0x82, this carries the
  32-bit line and trailing storage. Only the low word of 32 bits participates
  in comparison. The baseline loads two dwords before the call. No extra
  field is inferred. The raw interval [+0xf0,+0x139) now agrees for 73
  bytes including the unrolled file hash loop.
* LSDA 0x179544 and both builds place initializer and hour in one row,
  growth in another with the same cleanup, and exceptional unlock under
  action 1. The common pad moves from +0x519 to the target +0x537 and
  exceptional unlock coverage starts at +0x54e in both final and target.
  Cleanup uses r12 versus target r13. Nested panic lands at +0x55c versus
  +0x55b. The growth call is four bytes early. The final bcmp still uses
  RIP-indirect +0x2ba versus register-indirect +0x2b8.
* The shufpd relocation at +0x3ed has addend -5 including the trailing
  immediate. Its 16-byte constant matches VA 0x450790 (zero, all ones).
  This checks data content only. Call binding, actual initializer, helper
  identity, linkage and whole ELF remain open.

## Offline reproduction

From repository root with Darwin arm64, rustc 1.95.0 (59807616e),
Linux x86-64 std, Python 3.12.14, Capstone 5.0.7 and pyelftools 0.33.
[build.sh](build.sh) lists exact cached crates under ~/.cargo/registry/src,
editions and options. The scratch directory must be fresh.

```bash
set -euo pipefail
p="$PWD/research/work-items/RE-001-i3906-compiled-1545390-115"
w=$(mktemp -d)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
(cd "$w" && bash "$p/build.sh" && cmp base1.o base2.o && cmp new1.o new2.o)
python3 -I "$p/compare.py" "$w" | diff -u "$p/offline.log" -
```

[driver.rs](driver.rs) adapts the MIT [prior driver](../RE-001-node115-foundation-critical-counts/driver.rs)
and src/node115-base/src/{lock_id,crit_msg}.rs. It retains the prior
mutex layout hypothesis and reserve paths. [hour.rs](hour.rs) keeps the
calendar operation out of line. The pinned rustc-hash 2.1.0 was unavailable
offline. A cached 2.1.3 trial gave 1349 bytes. [fx.rs](fx.rs) independently
implements the observed string compression and integer steps for these keys.
The substitute build reproduces all 1352 prior count bytes and nine relocation
tuples in [records.json](../RE-001-node115-foundation-critical-counts/records.json).
No original dependency version or compiler pass selection is established.

[compare.py](compare.py) checks two builds per primary form and rejects
mutations in the loop, growth pad, nested action and constant. No linking,
execution of generated objects, runtime validation or gate change. Foundation
identity remains false. Next isolate why the loaded line stays live in r8
through probing while the target spills it and hoists bcmp into rbx.
