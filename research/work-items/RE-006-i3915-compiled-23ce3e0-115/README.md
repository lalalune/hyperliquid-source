# RE-006 #3915 · Perpetual cancellation release call

Orderbook, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested source `3a2ab957b183a2955a8848616ff36a956d078d9c`.
The [live shard](../../byte-windows/ob-unlinks.json) remains an extent mismatch.
Identity stays false. This experiment changes the full Rust caller in scratch.

## Result

[Offline log](offline.log) includes both original builds, the wrong-side
control and the revised object. Addresses are ELF VAs for #115 and offsets
from cancel_perp for objects. The E8 at 0x23cdf16 and PC-relative FDE at
file offset 0x11076c4 identify 0x23ce3e0..0x23d05fa.

| Body | Bytes | Calls | Release |
|---|---:|---:|---|
| #115 | 8730 | 90 | 0x23d029c indirect |
| Registered Rust | 8485 | 88 | observer wrapper |
| [Mutable lookup baseline](../RE-006-i3915-unlinks/BINDINGS.md) | 8495 | 91 | +0x1d4a PLT32 wrapper |
| ABI change alone | 8417 | 91 | +0x1d01 GOTPCREL, late side |
| ABI and saved side | 8404 | 91 | +0x1cf4 GOTPCREL, early side |

The baseline drops the lookup return. [Revised Rust](release.rs) passes it
in RDI, the book asset (+0x110) in RSI and the borrowed owner in RDX.
The call declaration follows the register order of Ch::apply in
`src/node115-risk-user-pos-apply/src/main.rs`. House and Ch are separate
projections. The external name is inferred and unresolved. No link or
type interchangeability is claimed. The trigger branch's unused saved
value cannot reach perpetual release. Spot still uses the wrapper.

* Native 0x23cf564 reads slot+0xd2. ECX spills to rsp+0x40 before half
  selection and reloads at 0x23d0295. The 0x108-byte copy from slot+8
  to rsp+0x98 supplies rsp+0x162 to event+0x4c at rsp+0x26c.
* Rust +0x1139 reads slot+0xd2. RSI spills at +0x115b to rsp+0x38,
  reloaded into RCX at +0x1ce9. The two 0x108-byte copies through
  rsp+0x200 to rsp+0x88 supply rsp+0x152 via rsp+0x58 to event+0x4c.
  R8 and R9 carry the removed price and original quantity from
  rsp+0x130 and rsp+0x168. The control instead shifts the word at
  rsp+0x150 by 16 and masks bit zero, taking the event side for release.
  These are provenance observations. A runtime difference requires the
  sides to diverge, which has not been demonstrated.
* The emitted house_mut matches 139/139 at 0x2a8b370 with the eight
  existing placements. The release slot 0x64e5a48 has a RELATIVE
  relocation to 0x4487db0. All 490 destination bytes agree with the
  [placed risk evidence](../RE-007-node115-agy-risk-relocation-fields/placed.bin)
  at offset 639085. The revised call emits FF 15 and a four-byte
  GOTPCREL field with addend −4. Placing that field alone at 0x23d029e
  against this slot gives FF 15 A6 57 11 04, 6/6 with no masks.
  The neighboring slot fails. The wrong-side control also matches 6/6.

No aligned body score or registration. The revised deficit is 326 bytes
versus 235 in the lookup baseline. The call-start distance from lookup
is 31 versus 40 native. Widths, registers, copies and cleanup differ.
The reachability check removes each logged mandatory site in turn,
following direct branches and call fallthrough without exception edges.
Data flow is manually traced assuming ABI preservation and no hidden
writes. Other caller relocations, helper internals, vtables, data and
whole-ELF identity remain open. Next isolate the extra removed-slot copy.

## Offline replay

From repository root, macOS arm64, Python 3.12.14, Capstone 5.0.7,
pyelftools 0.33 and installed rustup 1.95.0 Linux x86-64 target.

```sh
set -eo pipefail
p=research/work-items/RE-006-i3915-compiled-23ce3e0-115
python3 -B "$p/rebuild.py" | diff -u "$p/offline.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

[Rebuild](rebuild.py) uses the existing [compile_crate](../RE-006-i3915-unlinks/compare.py)
and [prepare](../RE-006-i3915-unlinks/bindings.py) with the sibling
Cargo.lock path versions, inline hints and allocator projection. DEPS
and OUT denote temporary directories. MIT source, object comparison
only. No Cargo resolution, target execution or runtime tests.
