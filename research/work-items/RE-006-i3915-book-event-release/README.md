# RE-006 #3915 | Which book journal entries need cleanup on unwind?

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference a7f5310aad681d696c708af89ed9c2fa2066ef3e. Static only.
Nine rust-core cleanup functions and one rust-alloc clear function. No
first-party or acceptance gate claim. All addresses are ELF VAs and
ends are exclusive.

## Evidence

The [perpetual insertion paths](../RE-006-i3915-perp-rows/README.md)
at 0x5919780 and 0x5919fc0 reach 0x5947550 twice each, at +0x7b0 and
+0x7c8. The matching loops at 0x5901dd0 and 0x5909b30 reach that same
drop, while 0x5905cf0 and 0x590da50 reach 0x5948db0. Iterator cleanups
0x594c310 and 0x594d4d0 independently give the enclosing strides of 696
and 712 in the increment and capacity multiply on both paths. The names
perp and spot are inferred from these callers.

The [journal consumers](../RE-006-node115-modify-cancel-replace/README.md)
also reach a third dispatcher at 0x593b1de and 0x593bd2e. It shares
the 632-byte element destructor with the first family, but has only
seven slots. Each dispatcher subtracts 2 from the first qword, selects
the final slot on borrow and takes a separate path above the last index.
For these three drops the following branch destinations are relative to each dispatcher.

| First word | Seven slots | Eight slots | Operation |
|---|---|---|---|
| 0 or 1 | +0x1ad | +0xf2 | inline pair at record base |
| 2 | +0x38f | +0x38f | return |
| 3 | +0x3b | +0x1ae | tail to 0x59545c0 on record +8 |
| 4 | +0xdb | +0xc1 | byte allocations at +24 and +128 |
| 5 | +0x10c | +0x17c | vector at +8, elements via 0x5b118c0 or 0x5b13310 |
| 6 | +0x55 | +0x3b | inline pair at record +8 |
| 7 | +0x193 | +0x1c8 | tail to 0x5955290 on record +8 |
| 8 | +0x1ad | +0x3b | unshifted or shifted pair respectively |
| 9 | default | +0xf2 | container or unshifted pair respectively |
| above 9 | default | default | tree cursor or two deque slices |

Only valid active variants are modeled. The default uses the high-bit
sentinel at +8 to select tree cleanup via 0x51dcf80. The other path walks
48-byte rows, freeing 8-byte elements from the vector at row +24.
The inline pair releases the outer allocation before the tagged slot.
For the unshifted smaller pair the first signed capacity is at +184,
the dword at +48 gates the capacity at +88, and the second half repeats
288 bytes later. The larger pair uses +192, +56 and +96 with spacing 296.
A dword of 2 skips the slot. Only positive signed capacities reach the
32-byte row deallocator. The outlined vector elements instead check an
explicit sentinel and zero. The probe keeps those two layouts distinct.

The tag 3 helper selects a recursive node at +0 or +8 and on both normal
return and unwind releases optional storage after the 168-byte node.
Tag 7 releases four byte buffers or two buffers followed by two trees.
0x593d760 clears the length before dropping 712-byte records. An unwind
continues at the next element. It retains the backing allocation, unlike
the owning iterators. The two callers are 0x555712b and 0x5559c6b.

### Converting and releasing a journal record

At 0x593ab2c and 0x593d5a4 the record is in RSI. The callers advance
by 696 and 712 bytes respectively after the call. Both callees ignore
the leading argument. An empty Rust function consuming the seven-slot
value reproduces both. They share the tag numbering above, but tail
directly to the outlined element for 6 and for the unshifted pair.
Tag 7 instead inlines the string and tree cleanup. The code for 5
walks the vector without the dispatchers' second element loop on
unwind. The two builds differ at the stride and capacity multiplier,
+171 and +196. The additional input registers at the call sites are
not interpreted.

The tag 3 tail uses 0x5b20e00, the [niche payload](../RE-010-i3919-exchange-ownership-niche-tail/README.md).
An explicitly released optional vector reproduces this 200-byte helper
including the cleanup after either prefix call. It places at 183 raw
bytes and 180 equal outside five fields. This shared helper is supporting
evidence only. Its prefix calls reach 0x5b1e430.

The caller cleanup at 0x593b124 passes RSP+0xf0 and R14. At 0x593d630
the arguments are RSP+0x260 and R14. Zero count returns before the first
load. The smaller slice starts at pointer offset 192 and steps by 288,
the larger at 200 with stride 296. Each skips the sentinel and zero,
then checks dword 2 before the second capacity. Each frees individual
row buffers and leaves the containing slice alone. These are independent
element widths from the 632 and 648-byte records of tag 5.

prefix.py follows eight calls through the LSDA tables at 0x3d8af8,
0x3d8b8c, 0x3d8c20 and 0x3d8c84. Each pair has one cleanup pad. The
first call runs with R14D zero. After copying 288 or 296 bytes through
slot 0x64df508 the caller sets R14D to one for the second call. The
landing pad passes this callee-saved value in RSI. Failure at the
first call therefore drops no sides and failure at the second drops
one. A second unwind routes to 0x64df4c0. prefix.log preserves the
call-site tables, setup and landing-pad bytes. The checker covers
these specific paths, without claiming all caller branches.

## Implementation and comparison

The MIT probe adapts the entry and event definitions from
[flush-records](../RE-010-i3919-exchange-flush-records/README.md) and
the [clear probe](../RE-010-i3919-exchange-record-clear/README.md).
Storage models sole ownership, valid capacities, trivially droppable rows
and non-unwinding deallocation. PhantomPinned is a codegen control for the
eight-slot record. Without it the 632-byte case kept the allocation pointer
across the element call and emitted 1,075 bytes instead of 1,091. Removing
the extra arm and that control gives the seven-slot build. No original
pinning, padding, source type or Cargo graph is inferred.

| FDE and full STT_FUNC | Sites | Table | Raw equal | Outside fields | Placed |
|---|---:|---|---:|---:|---:|
| 0x5945ff0..0x5946423 | 2 | 0x93716c | 1011 | 991 | 1075 |
| 0x5947550..0x5947993 | 34 | 0x937188 | 1027 | 1007 | 1091 |
| 0x5948db0..0x59491f3 | 26 | 0x9371a8 | 1027 | 1007 | 1091 |
| 0x59545c0..0x595467d | 7 | | 172 | 169 | 189 |
| 0x5955290..0x595537f | 7 | | 203 | 195 | 239 |
| 0x593d760..0x593d7d7 | 2 | | 109 | 103 | 119 |
| 0x5b65890..0x5b65c55 | 1 | 0x93e240 | 893 | 881 | 965 |
| 0x5b65c60..0x5b66025 | 2 | 0x93e25c | 893 | 881 | 965 |
| 0x5b10200..0x5b10299 | 4 | | 150 | 149 | 153 |
| 0x5b12af0..0x5b12b89 | 7 | | 150 | 149 | 153 |

Five configurations, two independent builds each. 5,635/6,040 bytes
agree raw and 5,532/5,532 outside 127 four-byte code operands. PC32, PLT32
and GOTPCREL use observed destinations with S+A-P and A=-4. All ten place
exactly. The 37 table PC32 fields keep their own compiler addends and
reproduce all 148 bytes. The CIE personality reference, FDE back-reference,
code and LSDA offsets are placed separately. LSDA bytes match throughout.
Only clear has four trailing object CFI no-ops and a different length field.

windows.json retains target bytes, operand identities, raw differences,
FDE records and 92 direct E8/E9 sites decoded from their enclosing FDEs.
The per-address comparator checks one selected FDE. all_shape_matches
separately searches every equal-length FDE. The clear peer 0x241b0a0
calls 0x242b530. Event peer 0x230e2d0 uses 0x24722c0 for the three tree
references. 0x4e517c0 uses 0x5242f10 like 0x5955290. None earns additional
credit here. The other eight shapes are unique. Each code and table byte
gets a low-bit corruption check. Extent, relocation symbol, addend and
frame-address mutations are rejected. Swapping widths changes 24 bytes
in the eight-slot drop, ten in the element and two in clear.

## Reproduce

From the repository root with Python 3.12, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 (59807616e, LLVM 22.1.2). release.py uses the locked
flush-records probe in temporary directories under work/, replacing
exch/src/lib.rs with record.rs or consumer.rs. It runs cargo +1.95.0 rustc -j 4 --quiet
--release --offline --locked -p exch --lib with -Csave-temps, ThinLTO,
opt-level 3, 16 CGUs, overflow checks and
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all".
Only the separate Rust test harness runs, with the system allocator.

    d=research/work-items/RE-006-i3915-book-event-release
    python3 "$d/release.py" >work/book-release.log
    cmp "$d/offline.log" work/book-release.log
    python3 "$d/prefix.py" >work/book-release-prefix.log
    cmp "$d/prefix.log" work/book-release-prefix.log
    rustc +1.95.0 --edition 2024 --test "$d/record.rs" -o work/book-release-tests
    work/book-release-tests --test-threads=1
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x5947550 --stop-address=0x5947993 artifacts/node/115/hl-node

## Results and limitations

The probes reproduce the two 185-byte element drops. The 297-byte
recursive object places at 0x5953470 and 0x5b1e430. All four already
have coverage. The local node referenced by the tag 3 object measures
196 bytes. The primary tree at 0x5242f10 differs in 14 non-field bytes
and the cursor at 0x51dcf80 in 770. The checker preserves all three
failures and verifies the two separately registered linked tree bodies.
No single linked image follows. Allocator and panic slots resolve to
0x635de30 and 0x1680cab. The personality slot resolves to 0x5cad7b0.
Runtime internals, indirect callers, component-wide data and vtables,
the complete denominator and identity remain open. Next reconstruct how 0x593a7a0 and 0x593b2f0 build the converted record and map the success paths through 0x50a8630.
