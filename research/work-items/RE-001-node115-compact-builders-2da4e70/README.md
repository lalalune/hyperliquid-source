# RE-001 #3906 · Seven 32-byte row builders at 0x2d9ebd0 through 0x2daa080

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d063d07fc0. Static only. The 424-byte constructor at 0x2da4e70
was a 457-byte miss in RE-001-node115-nonzero-map-27cd1a0. Can the
constructor and its neighbours be separated by the values read before
the build call?

## Observations and interpretation

Each row names one complete .eh_frame FDE in ELF VAs. The call to each
builder is inside the indicated visitor. These are models for the row
layout. The group has a common string-like key. Each visitor's value
reader gives evidence independent of the builder's bytes.

| Target [start, end) | Visitor / build call | Evidence for value model |
|---|---|---|
| 0x2d9ebd0..0x2d9ed78 | 0x27a3f90 / 0x27a4124 | 0x1d772e0 → u64 |
| 0x2d9fc50..0x2d9fdf8 | 0x27edb10 / 0x27edcb7 | 0x21e91a0 → 0x1ff1840 → 0x28651b0 → 0x1fa4630, MarginMode |
| 0x2da1060..0x2da1208 | 0x278a770 / 0x278a924 | 0x1df1480 → u8 |
| 0x2da17b0..0x2da1958 | 0x2794160 / 0x2794314 | 0x1e3e5e0 → a boolean |
| 0x2da4380..0x2da4528 | 0x27dfa30 / 0x27dfb8a | 0x1ddddf0 → 0x25d7ab0, wrapped KeywordHint model |
| 0x2da4e70..0x2da5018 | 0x27cd1a0 / 0x27cd33f | 0x17c1880 → 0x17f9370 → a nonzero u32 |
| 0x2daa080..0x2daa228 | 0x27d4750 / 0x27d48aa | 0x1dd4ae0 → 0x25d7ab0, KeywordHint |

For the four scalar cases the checker verifies the reader's RIP-relative
vtable address, relocated slot +24, formatter, literal and exact length.
In particular the adjacent u8 and f64 strings at 0x94517e are separated
by the two-byte length. An earlier stand-in for a caller of 0x2da1060
uses bool. Only the specific caller above is used to infer u8 here.

The margin table at 0x643e188 gives normal, noCross and strictIsolated.
Both hint tuple readers call 0x1e41b20, then 0x25d7ab0. That reader calls
0x1e23620, which calls 0x25d3340. The latter references 0x6432c68.
The seven relocated strings and lengths agree with dateTime, date, string,
shortString, hlPerp, uInt and uDecimal. Enum names follow the MIT
RE-008-alt-state-type-decoders vote models. The extra Hint wrapper
ensures separate typed roots. Its position is arbitrary. Neither the
wrapper nor the original field names are recovered.

## Compiled comparison

The build reuses the MIT text-builders-2dacee0 build of SmallMap and
its locked allocator. The compact roots take vectors by value and call
small_map::build. No release roots are needed here. The map sorts,
rejects adjacent duplicate keys, shrinks small deques and collects trees
above 64 rows. The checker tests the stride of 32 and threshold of 64.
The compiler emits all seven STT_FUNCs in one build, including separate
tree and driftsort symbols for each. Each has the same prelink instruction
hash. The seven link destination vectors and target hashes are distinct.

- 2,674 of 2,968 raw bytes and 2,660 of 2,660 outside 77 four-byte
  PLT32 and GOTPCREL fields with addend -4 agree. No raw-equal body.
  The linked vector check includes bcmp, deallocation and unwind
  references. Each builder has 28 equal LSDA bytes. FDE, CIE and CFI
  checks allow alignment NOPs and resolve linked addresses separately.
- For each instance the insertion sort, element drop, vector cleanup
  and deque cleanup qualify separately. Shrink, tree collection and
  driftsort measure 348/334, 670/358 and 298/292 compiled/target bytes.
  Recompiling the same roots at four units recovers the 334-byte
  VecDeque::shrink_to under the exact mangled name of each six-unit
  callee. All 302 bytes outside eight fields match at each of five
  distinct destinations. Three callers share 0x24d1790. The six-unit
  version duplicates stack stores on the path after offset 0x6e where
  the target jumps to the common block at +0xd3. This is a separate
  compiler context. The five entries already appear in the collections
  peer-relocations packet. No helper credit.
- Linking the same roots as an rlib at ten units into a four-unit
  ThinLTO executable recovers all seven helper roles per builder.
  Lookup uses the exact six-unit symbol, including its disambiguator,
  against the saved post-LTO objects. This gives 45 distinct symbol
  and destination pairs at 39 target addresses. All qualify under
  the relocation and operand checks. The five shrink, seven tree and
  seven sort bodies also match their unwind tables (436 LSDA bytes).
  The other 20 helper unwind records were not compared. At ten units
  before linking, tree and driftsort were 364 and 298 bytes in a
  separate object-only probe. Each retained an allocation shim call
  absent at offsets +0x4e and +0x8b respectively in the target.
  No bytes were removed from the compiled bodies.
  Distinct compiled symbols can reach equivalent
  shared helper bodies in the target, and conversely some shared
  compiled cleanups have several target destinations.
- As a control, the same link profile on the four 48-byte row models
  in text-builders-2dacee0 recovers the four 375-byte tree helpers
  and four 277-byte driftsorts, including 192 LSDA bytes. The full
  helper check qualifies 24 of 28 calls. For both optional values the
  element and vector drops now miss at 89/84 and 149/144. Their
  six-unit matches stand separately. This is a check on sensitivity
  to compiler context and gives no additional address coverage.
- Both shifted extents fail per body. One low-bit flip per byte fails
  text or displacement checks. All 42 cross-substitutions pass masking
  and fail the caller-specific linked vector. A mask alone cannot
  distinguish these models. Original generic identities, data and
  recursive call bindings, allocator internals and whole ELF remain open.
  No acceptance gate change. The qualified helper set and the seven
  qualified builders still come from separate compiler contexts.

## Replay

Run at repository root with Linux x86-64, rustc 1.95.0, locked dependencies
in cache, GNU c++filt, Python 3 with assertions, pyelftools and Capstone.
The script uses two fresh roots, six and four local ThinLTO units, a ten-unit rlib link,
overflow checks,
v0 symbols and saved objects. No captured or generated executable runs.

```sh
p=research/work-items/RE-001-node115-compact-builders-2da4e70
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/compact-builders.log
cmp "$p/offline.log" work/compact-builders.log
python3 tools/byte_window_overlaps.py
```

Initial capture used compact.py with the first build directory and
`--write`. Use RE-008-alt-state-decoders/census.py with
`--packet "$p" --register` and then make catalogue for registration.
