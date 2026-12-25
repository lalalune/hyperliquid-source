# RE-004 #3908 · How does spot metadata select a second recipient?

Assets, Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs [0x3d4e900,0x3d4eb5e), 606 bytes. Source baseline 20fb72a422.
One complete relocation-qualified function, zero raw-identical selected
functions, zero unmatched selected functions. No gate change.

## Reproduce

From the repository root on Linux x86-64 using rustc 1.95.0 with LLVM
22.1.2, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-004-spot-recipient-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
objdump -d -Mintel --start-address=0x3d4e900 --stop-address=0x3d4eb5e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x55cec80 --stop-address=0x55cee17 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22e6595 --stop-address=0x22e666c artifacts/node/115/hl-node
```

The replay compiles two sets of relocatable objects, runs Rust tests of
the reconstruction and compares both builds to static target data.
No captured code runs. The evidence writer uses
`bash "$p/replay.sh" --generate >"$p/offline.log"`. Registration uses
`python3 -B "$p/census.py"` and then `make catalogue`. The comparison uses std and the repository's MIT src/node115-base/src/l1_map.rs.
The setter test also builds src/node115-assets offline with its Cargo.lock.
The conversion follows the observed bounds also modeled by the MIT
RE-004-node115-fee-distribution-identity probe.

## Observations

The complete .text FDE at index 69050 ends two bytes before the next
unwind start. At 0x3d4e90b the third argument is compared unsigned with
metadata+0x28. The failure uses location 0x64768d8, l1/src/spot_meta.rs
line 119 column 33, then GOT 0x64df830 → 0x1680c10. This corroborates
RE-001-node115-loc-edge-3d4eb51. The row address is the pointer at +0x20
plus index times 0x158. Byte +0x142 other than one yields output tag
zero. With tag one the function copies 20 bytes starting at +0x143.

The lookup at metadata+0x2e8 has two representations. The tree path
compares keys and descends using the height and child array. The other
path calls 0x4556d70 and requires both a successful search tag and index
below the deque length. Neither successful path reads a stored Boolean.
A hit and nonzero row word at +0x118 jump to zero credit at 0x3d4eb24.
A hit with zero passes zero through the division at 0x3d4ea31. A miss
converts the unsigned word to binary64 and divides at 0x3d4eb0a.
The common result has tag 1, address at +8 and amount at +0x20.

The call at 0x22e65a4 in FDE 0x22e6390 uses GOT 0x64e4eb0 and passes
the current remainder in rcx. The caller checks tag 1, copies the address
and loads the amount into r12. On the no-carry path it credits at
0x22e6652 before subtracting at 0x22e6655. A borrow clears r15 and
calls through 0x64e4ea8. This agrees with the second path described in
RE-007-risk-spot-keyed-debit. No caller credit here.

## Which rates can the setter write?

The two 199-byte setters at 0x55cec80 and 0x55ced50, already credited
in wave 5, load a vector pointer and count at +0xb0 and +0xb8. The
recipient uses +0x20 and +0x28. The inferred base adjustment is +0x90.
Both sides use stride 0x158 and a qword at row+0x118. The setters read
the old value at PC+0x40 and store RCX at PC+0x8d. The three reads in
the recipient are at 0x3d4e9ef, 0x3d4ea1d and 0x3d4eada. These accesses
support identifying the numerator as deployer trading fee share. The
offset agreement does not prove aliasing of particular runtime instances.

The unsigned check at each setter's start+0xd limits updates to 100000.
A proposed 100001 fails before the previous value is read. The chain
byte is at +0xb9a in the first copy and +0x170a in the second. See
RE-004-node115-stream-e1-thinlto-logic-and-debug-byte-matches for the
existing writer comparison. The replay checks the operands in both
FDEs and retains the raw bytes in census.json. Neither adds credit.

The Rust control applies the integrated update rule then reads the
resulting row. It spans indices 195 and 196, chain tags 2 and 3, first
initialization, a decrease, a reset and a rejected increase. On a
rejected update the previous rate remains in place. A preloaded value
of 101000 tests the reader's upper bound only. Neither setter could
establish that value.

## Implementation and comparison

The model divides the row numerator by 100000.0 and accepts fractions
through 1.01 inclusive. Larger fractions keep the recipient with zero
credit. Thus 101000 and amount 100 yield 101, while 101001 yields zero.
The product is converted with truncation and unsigned saturation after
floating-point rounding. For example amount 2^53+1 at numerator 100000
yields 2^53. Tests also exercise the upper u64 bound, absent recipient,
invalid indices, both values in a wrapped deque and a multi-level tree,
and a present key with zero rate.

Using an early return on absent address yielded a 610-byte candidate
with split tag stores. Option::map around the membership and rate match
restores the common store. The two builds reproduce the same 606-byte
STT_FUNC, references, literal pool, CIE and FDE. bodies.bin holds the
unlinked function. census.json holds the raw target, linked and object
frames, exact offsets, symbol names and signed addends. The target CIE
matches. The FDE program and range match after separately binding the
PC and CIE and allowing four trailing zero padding bytes in the object.
No LSDA. Only this target matches among 30 equal-size .text FDEs.

543/606 bytes match raw and 542/542 outside the sixteen disp32 fields.
All 606 match after S + A - P placement with A = -4. The references are

| Offsets | Binding |
| --- | --- |
| 0xeb | PLT32 to 0x4556d70, raw-equal deque helper |
| 0x135, 0x20e | PC32 to 0x459510, denominator |
| 0x13d, 0x216 | PC32 to 0x4590b8, cap |
| 0x154, 0x1f2 and 0x15c, 0x1fa | PC32 to 0x451210 and 0x450170, unsigned conversion |
| 0x178, 0x186, 0x194 | PC32 to 0x459010 and twice to 0x459090, infinity and 2^64 |
| 0x1a8, 0x1c9 | PC32 to 0x459360 and 0x458d58, 2^63 and binary64 predecessor of 2^64 |
| 0x254, 0x25a | PC32 location and GOTPCREL panic slot described above |

All eight literal objects match in full. Each destination is checked at
its decoded operand. All 606 one-byte mutations and 16 shifted destination
controls fail. The 289-byte deque helper agrees raw, but matches 11 of
150 equal-size FDEs and is already studied in RE-004-spot-fee-request-115.
No helper or twin credit.

## Does the JSON reader enforce the setter cap?

At source baseline c1313ffac9 the existing [TokenInfo reader](../RE-004-i3908-assets-json-struct-readers-wave2c/README.md)
uses stand-ins for children. This follow-up checks the child's actual
identity and the flow into the row. Run the same replay above. To inspect
the individual steps use

```sh
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4109400 --stop-address=0x410d5e5 "$elf"
objdump -d -Mintel --start-address=0x3eedde0 --stop-address=0x3eede53 "$elf"
objdump -d -Mintel --start-address=0x3ef2dc0 --stop-address=0x3ef2f45 "$elf"
objdump -d -Mintel --start-address=0x3c449d5 --stop-address=0x3c449e7 "$elf"
objdump -d -Mintel --start-address=0x3d33ac0 --stop-address=0x3d33bbc "$elf"
```

* The map path at 0x410a0df calls 0x3ef2dc0. It saves RDX at rsp+0x2c8
  and rejects error tag 1. The presence flag at rsp+0x2a0 links the
  duplicate check at 0x4109adf to the missing-field path at 0x410b91d.
  That path names the 26 bytes at 0x7c21e7, `deployer_trading_fee_share`.
  At 0x410bbe9 the successful path moves the word to rsp+0x3f0.
* The sequence path at 0x410cc4a calls 0x3eedde0. The wrapper calls the
  same number visitor at 0x3eede20. On success it returns tag 1 and
  the word at +8. The caller checks tags 2 and 1, stores the word at
  rsp+0x2d0 and copies it to rsp+0x3f0 at 0x410d140.
* Both paths use a 344-byte record at rsp+0x2d8. The difference is
  0x118. The MessagePack writer loads that offset at 0x3c449d5. Its
  child 0x3d33ac0 writes marker 0xba and two overlapping 16-byte
  constants that spell the same name, then calls 0x3d51450.

[rate.rs](rate.rs) projects one field using serde 1.0.229 and
serde_json 1.0.154 from the reader's locked dependencies. Both builds
emit a 389-byte u64 visitor. Of these bytes 342 agree raw, 341/341
agree outside twelve actual disp32 fields and all agree after placement.
CIE and FDE instructions agree, with no LSDA. All 389 byte mutations
and twelve redirected placements fail. See `fee_path` in census.json
for disassembly checks, raw code, destinations, frame bytes and hashes.
The log retains full compiler names. After two-build comparison only
the visitor's symbol labels in the JSON omit the Rust hash, LLVM suffix
and anonymous constant hash that varied across build paths.

Eight of 139 equal-length FDEs match the mask. In particular 0x3ef3110
passes the same comparison but its two diagnostic tables point to a
formatter for `usize`. Both tables for 0x3ef2dc0 lead to `u64`, consistent
with [the earlier visitor comparison](../RE-002-node115-json-number-visitors-link/README.md).
The panic location in the target names serde_json/src/read.rs at 570:9.
No new visitor, wrapper, serializer or parent credit. The probe's integer
parser is 391 bytes versus 390 at 0x3ef2440. Its body, complete error
data, allocator and remaining dependencies are outside the match.

The two observed success paths copy the unsigned value without a
100000 check. With a present recipient outside the membership map and
amount 100000, the Rust projection passes 100001 and 101000 through
to those same credits. It also accepts 101001 and u64::MAX as JSON
integers, each yielding zero credit. Missing, duplicate, negative,
fractional, exponent, overflow, null and quoted inputs are negative
controls. These tests use a one-field object and sequence. They do
not exercise the full 13-field decoder or show that a node loads such
a record into a live market.

## Inferences and limits

Token, recipient and rate are inferred roles. The Boolean map value type
models a compatible stride. The binary does not establish that type or
explain why membership suppresses credit. The panic location binds to
target data and is not a raw match of the compiler's source location.
No full map provenance, panic implementation, caller, unrelated vtables
or whole-component identity is claimed. Next check whether post-decode
metadata validation imposes a tighter bound before installation.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:119:33` in 0x3d4e900 (token lookup
unwrap); the harness had the unwrap in `spot.rs`. The lookup is now `Meta::token` in
`l1/src/spot_meta.rs` (a `[path]` module, unwrap on line 119, column 33) and `replay.sh` passes
`--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does. `verify.py` passes
without `--write`: `bodies.bin` and `census.json` are unchanged. In `offline.log` only the
`spot.rs` digest and symbol hash suffixes of the serde_json helper objects (`rate.rs`, unchanged)
differ from the earlier log. After the change `tools/panic_locations_115.py` reports 1
first-party Location, 0 without harness code.
