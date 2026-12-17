# RE-006 #3915 · Price-level user view and priority range on the lower book paths

Orderbook, Linux x86-64 node #115, ELF VAs. Target
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8e5c836fd428db0278924fae5cbf56552a7730f4`. Static offline analysis.
Question: can two independently compiled Rust specializations match the
lower call sites with **all** displacements placed from outside the bodies?

## Observations

* `0x23ff510..0x23ff709` (505 B) receives calls at `0x22e6180+0xed` and
  `0x22e8390+0x851,+0xa05,+0xfcf`, all structurally reachable. At +0x70
  the stride is 0x110. The loop reads a next link at +0x10/+0x18, size at
  +0xe0, and compares bytes at +0xf8. One branch appends the +0xf0 word
  at +0x105. Carry branches at +0xca and +0x119 reach separate event
  calls, then saturate the respective total to u64::MAX on overflow.
  The vector, price, other total and own total occupy output +0, +0x18,
  +0x20 and +0x28. The names follow the [level reconstruction](../RE-006-node115-orderbook-ws-thinlto/harness/book/src/level.rs).
* `0x262dc90..0x262de3f` (431 B) is called at `0x23ebea0+0x2acc` and
  `0x23f0a80+0x2fa2`, each 13 bytes after a call to 0x2dbd590.
  These are decoded instruction boundaries. Both enclosing FDEs contain
  jump tables and their full CFGs remain open. The tag-one path switches
  slices when the first is exhausted, advances by 24 (+0x40) and returns
  the value at +16 (+0x47). The tree path has two distinct unwrap failures.
  Interpretation as priority iteration follows the [range reconstruction](../RE-006-node115-priority-range/README.md)
  and the [append path](../RE-010-node115-exchange-perp-append/README.md).
  The iterator does not itself establish comparison order.

## Comparison and limitations

[windows.json](windows.json) retains unlinked bodies, compiler relocation
records and destinations, input hashes, frames and LSDA. [bodies.bin](bodies.bin)
contains the resulting placed objects. Each specialization matched in
two builds in fresh directories. Before placement 477/505 and 415/431
bytes agree. After applying S+A-P to seven and four fields respectively,
2/2 full FDE text extents agree (936/936, no masks). Zero unmatched.
The previous 0x518f040 and 0x4e188f0 windows receive no additional credit.

* For GOTPCREL we take slots from those prior functions, checking
  RELATIVE destinations against the registered foundation bodies for
  growth, overflow, free and unwrap. This disambiguates multiple slots
  for growth. PLT32 uses the dynamic _Unwind_Resume jump slot.
* PC32 location addresses come from independent LEAs. The level overflow
  record comes from 0x23cd2d0+0xac and resolves to l1/src/qtys/mod.rs
  line 831 column 1. The Rust harness emits its own location (line 26
  column 41). **That data differs.** The code match assumes binding the
  diagnostic to the original site. For range, 0x262dae0+0x192 and +0x1a1
  identify navigate.rs 79:47 and 78:53. We check target file paths and
  compare the compiled location lengths and coordinates from another
  codegen unit. No claim for the entire data sections.
* Actual CIE/FDE pointers and LSDA references are resolved separately.
  The CIE matches outside the personality reference. The FDE range,
  augmentation size and CFI agree apart from four extra trailing zero
  padding bytes in the level object. Both 16-byte LSDA records agree.
  [offline.log](offline.log) includes call-site ranges, personality
  destination, raw differences and rejection of truncation, changed
  LSDA, stride, carry branches, value displacement and each placed field.

## Reproduce

Linux x86-64, rustc 1.95.0, Capstone 5.0.7 and pyelftools 0.33.
Use the two existing locked workspaces and their release profiles with
ThinLTO and overflow checks. The verifier sets four Cargo jobs and saves
post-ThinLTO objects. With dependencies cached, run from the root.

```sh
p=research/work-items/RE-006-level-range-23ff510
python3 -B "$p/verify.py" --rebuild >work/level-range.log
cmp work/level-range.log "$p/offline.log"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial generation use `--write` (includes both builds).
Main registered both targets in `exact-copies.json` (166a594cb0)
during this lane's work. This packet independently rebuilds and
places them, checks the registered windows and adds external
location, caller and unwind evidence. The local windows in
`windows.json` are comparison records only. No duplicate registration
or additional coverage claimed.
Default replay checks saved compiler outputs and current target bytes.
No target execution. The level workspace initially lacked cached hashbrown
and indexmap. A locked Cargo fetch supplied them before offline builds.
No claims for transitive helpers, global data, vtables, full caller
identity or the component denominator. Identity stays open. Next compare
0x2dbd590 with the range constructor, including endpoint checks.
