# RE-008 #3926 — heartbeat map initialization at 0x5a71aa0

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `4016ed9073276ae6adeb48b050dc0ece4b6081a2`.
Can one Rust row initializer explain both timestamp copies, the partially
written 20-byte temporary and the 104-byte insertion input? Two independent clean builds of
`populate.rs` qualify for one full function window after relocation.
Three earlier unequal candidates are retained as controls. No gate change.

## Evidence

Coordinates are ELF VAs. The caller [0x5a71ee0,0x5a722ec) references the
Location for node/src/consensus/heartbeat_tracker.rs line 59 column 39 at
0x5a720fe. Its call at 0x5a72221 uses slot 0x64e87c0. The slot resolves to
the complete 752-byte FDE [0x5a71aa0,0x5a71d90). The static query packet
RE-008-node115-heartbeat-query-static retains the original disassembly.

A second call through the same slot occurs at 0x2e17f27 inside
[0x2e157c0,0x2e197f5). At 0x2e179b0 the Location 0x6451bb8 identifies
node/src/consensus/mempool.rs line 516 column 38. The LEAs immediately
before this call select RAX+0x538 and RSP+0x3e0. Both callers establish
consensus context. The once-per-call timestamp, tracker offset and
row constants belong to this caller of generic insertion. No separate
credit is assigned to the inlined iterator or to any callee.

0x5a71abc calls via 0x64e0990 to 0x1629690 once before testing the root
and length. The loop copies a 20-byte key at 0x5a71b1a..0x5a71b30.
The four arguments at 0x5a71bb3 are rsp+144, receiver+328, rsp+16 and
rsp+40. The direct call goes to 0x4dda030. The 0xf8 frame puts the
104-byte row immediately before the return area. RBP is rsp+128.
R14 is rsp+152. The stores at 0x5a71b37..0x5a71b47 write 12 bytes
there from rsp+4. The next four instructions write the same 12 bytes
at RBP. The final two loads at 0x5a71b88 and 0x5a71b92 read from
rsp+160 and rsp+144. Only the **last 12** of the 20 bytes copied into
the row from this temporary have a defined source in the initializer.

| Row offset, end exclusive | Observed initialization |
| --- | --- |
| 0..8 | zero qword |
| 8..16 | no store |
| 16..32 | zero vector |
| 32..40 | 0x4066800000000000 (180 as f64) |
| 40..44 | zero dword |
| 44..56 | no store |
| 56..60 | zero dword |
| 60..68 | copied from rsp+144..152, outside the clock stores |
| 68..80 | clock result via temporary |
| 80..88 | zero qword |
| 88..100 | clock result directly |
| 100..104 | no store |

This accounts for 72 bytes with known provenance, eight copied without
a known value and 24 untouched. In particular, treating the interval
60..68 as zero would overstate the evidence. The insertion result can
reuse the temporary's stack slot after the input is complete.

## Implementation and comparison

The independent Rust model uses the same 20-byte key, 128-byte map pair
and map offset as the tracker drop packet. An optional u64, an EMA,
two optional chrono times, a counter and two times are layout hypotheses.
The None discriminants explain why not all payload bytes are initialized.
The name of the clock is inferred from the matching call shape and
the linked Utc::now symbol. Neither the private source types nor the
original meaning of the zero at +80 is established.

### Complete match

`populate.rs` borrows the timestamp for the row constructor, returning
the history through a separate module. The latest time and count are
direct fields with compile-time offset checks. A single-element
`array::from_fn` expression isolates the latest time copy. This is a
compiler experiment. The bytes do not establish the original spelling,
a source array, or the private types. The root and length checks occur
after the clock call. An empty set bypasses insertion. Each loop trip
decrements the remaining count and passes the next key and a fresh row.
The relative loop targets are +0x70 and +0x77.

Two locked offline builds yield the same 752-byte object body
(`bodies.bin`). Of 752 bytes, 739 equal the captured bytes raw.
All 736 bytes outside four ELF relocation fields agree, including the
20-byte copy, store order, branches and padding. Each field has width
four and addend -4. The verifier resolves each local linked operand,
then places the four fields using the target destinations below.
All 752 placed bytes agree. The captured and linked addresses are
different. The test does not establish whole-program placement.

| Offset | Kind | Target destination | Local interpretation |
| ---: | --- | --- | --- |
| 30 | GOTPCREL | 0x64e0990 to 0x1629690 | Utc::now |
| 276 | PLT32 | 0x4dda030 | L1Map::insert |
| 738 | PC32 | 0x64a3718 | alloc/src/collections/btree/navigate.rs 534:47 |
| 744 | GOTPCREL | 0x64df830 to 0x1680c10 | Option unwrap failure |

The object, local link and capture agree in FDE range, CIE, CFA program
including padding and LSDA. The LSDA covers [0,735) without a landing
pad and [735,748) with a landing pad at +750. There is no vtable
reference in this extent. A one-bit mutation per byte fails the byte
test in 736 positions and the destination test in the 16 field bytes.
One-byte truncation and extension fail. A build with 179.0 in place
of 180.0 keeps the extent and fields but fails at +208 alone outside
those fields. See `match.log` and `census.json` for hashes, raw differences,
helper extents and controls. The preserved `offline.log` covers the
earlier candidates only.

### Earlier unequal candidates

In `check.py`, primary refers to the first five-unit `row.rs` build.
The primary and target have identical bytes at +0x77..+0x90 (remaining
count and key) and +0xfe..+0x114 (argument setup through the call opcode).
In the intervening 110 bytes the checker compares four straight-line
groups of 7, 16, 9 and 62 bytes at explicitly different offsets. It
checks all four instructions of the remaining 16 bytes by decoded
operands. The compiled temporary uses R15 where the target uses R14.
The target zeroes the vector before the time copies and clears +80
before +0. The probe clears the vector after both copies and +80 last.
Both write the temporary before reading it and finish the vector zero
store before reusing XMM0. These are local observations only. No group
reordering or register substitution is credited to byte coverage.

The primary emits 797 bytes and adds a test at +0x12b and a second
unwrap path to alloc/src/collections/btree/navigate.rs line 161 column
36. Both have the line 534 column 47 error location. Four units emit
702 bytes, lose the temporary and move the insertion field from +276
to +236. All three object frames agree with their own linked frames. All
differ from #115 in range, CFA program and LSDA. The log preserves
these records, whole-body hashes, field offsets and the decoded
locations. The only object-to-local-link masks are four-byte PC32,
PLT32 and GOTPCREL fields with addend -4. Each linked destination is
checked. The target displacements are decoded independently. The
comparator rejects all three unequal full extents without padding or
truncation. Each one-bit change at bytes +0x77 through +0x113 of
the primary must be rejected by the local store check.

### Traversal control

As a separate code generation experiment, build.sh inlines the history
constructor and builds that same value via a one-element array.
This is a probe of aggregate copying, with no inference that the original
code used an array. The 736-byte result preserves the 20-byte copy but
changes the prologue and store schedule. From the first instruction
following the insertion call to the FDE end, the lengths agree at
472 bytes (object +264 and target +280). Of those, 466 match raw and
464/464 match outside the two PC32 and GOTPCREL fields for the error
location and handler. All 472 positions have mutation controls.
The two branches leaving this span return to +0x60 and +0x67 in the
probe, +0x70 and +0x77 in the target. The matching displacements do
not establish equal destinations in the preceding block. No suffix
is counted as a window.

## Reproduce

Run from the repository root with a materialized capture, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0 (LLVM 22.1.2).
The locked dependency probe is RE-001-node115-foundation-latency-status,
Cargo.lock SHA-256 `1e6b730935ac37c4f3fc0eb81f3107f60adf88d9889fc6e8fe601cc9b1c97899`.
build.sh uses offline vendored sources, ThinLTO, opt-level 3 and overflow
checks. No built probe or captured executable is run.

```sh
set -e
d=research/work-items/RE-008-i3926-heartbeat-init-5a71aa0
(cd "$d" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    out=work/heartbeat-init-$n
    bash "$d/build.sh" "$out"
    python3 -B "$d/check.py" "$out" > "$out/result.log"
    cmp "$d/offline.log" "$out/result.log"
    python3 -B "$d/census.py" "$out" > "$out/match.log"
    cmp "$d/match.log" "$out/match.log"
done
```

## Remaining gaps

One selected FDE qualifies after relocation, zero are raw identical.
The local clock body is 264 bytes against 261, with a different CFA.
Insertion is 1510 against 1526 with different CFA and LSDA. The unwrap
handler has the same 25-byte range and frame but its code is not
credited here. The callee names describe the local link. Helper
identity, the full tracker layout, allocator, data placement and the
component denominator remain open. Next compare the 408-byte tracker
construction and cleanup at 0x5a71ee0 against this initialized map.
