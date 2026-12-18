# RE-006 #3915 • Which mapped spot orders render a position trigger?

Orderbook, static Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Source base 7858003872. One unmatched row
function, one supporting helper placed. No registration or gate change.

## Observations

The two E8 references to 0x58ecac0 in .text decode from their enclosing
FDE starts. 0x58ea606 takes input at rsp+0xe0 and a 20-byte user copied
to rsp+0x340. At 0x58eeb3d the [mapped builder](../RE-006-i3915-trailing-price/)
tests for tag 2. On equality it advances the input pointer by eight and
calls at 0x58eeb50. Neither the other mapped branch nor the
[slab projection](../RE-006-i3915-slab-row/) uses this condition helper.
There is no R_X86_64_RELATIVE addend equal to the row entry. Indirect
calls and jumps remain open.

* 0x58ecb20 and 0x58ecb28 read two words at +0 and +8. 0x58ecc95
  and 0x58ecca7 skip the division for absent and zero size respectively.
  Both join at 0x58ecd5b with zero. 0x58ecf22 and 0x58ecfa7 publish
  the same double at row +0x68 and +0x88. 0x58ecf7d inverts the low
  tag byte, stored at +0x92. Only absence produces one there for
  canonical tags. The optional size and position names are inferences.
* 0x58ecdab passes input +0xb8 and 0x58ecdca reloads the side from
  +0xb2. At 0x58ecddf the call to 0x5a22ef0 formats the trigger text.
  Its XOR at 0x5a22ef5 chooses above on unequal flags and below on
  equality. The second flag comes from input +0xc1. The price qword at
  +0xb8 separately supplies the double stored at +0x80. Both conversions
  use quote byte 73 minus base byte 72. Underflow, missing token and
  invalid pair lead to distinct panic sites.
* 0x58ece33..0x58ece49 constructs an iterator from +0x38 and +0x40,
  stride eight. Book, user and metadata follow it into the
  [collector](../RE-006-i3915-children/) at 0x58ece72. 0x58ece9b
  calls the kind method through 0x64e5a58. The output includes flag
  one at +0x91, tag five at +0xa5 and 17 bytes from input +0xa1 at
  +0x94. The projection gives the input a 200-byte prefix. These offsets
  do not establish its complete type or the meaning of every tag.

## Implementation and comparison

[trigger.rs](trigger.rs) adapts the MIT slab and trailing projections,
the [Batch 5 text model](../RE-004-i3908-b5-prices-at-precision/) and
[Amount Display](../RE-006-i3915-trailing-text/amount.rs). Formatting
directly in a private function promoted trigger fields to separate
arguments (290 bytes). Exposing a typed function pointer preserved the
borrowed ABI. Borrowing the token slice before the two indices fixed a
load-order difference. The same compilation emits both bodies.

* The assets helper 0x5a22ef0..0x5a2301b has 247/299 raw bytes equal
  and 299/299 placed with 15 RELAs. The 24-byte CIE and 36-byte FDE
  match after placement. No LSDA. This supports the existing assets
  record and adds no duplicate orderbook coverage.
* Row 0x58ecac0..0x58ed0e1 is 1,569 bytes versus 1,568 compiled.
  No aligned byte total. The comparison retains both whole source
  forms, their 40 RELAs and the target SHA-256 in [offline.log](offline.log).
  PC32, PLT32 and GOTPCREL fields use S+A-P with A=-4 except +4 for
  the final PURR/USDC byte. No byte masks. Bindings use observed
  destinations, checking object symbols, the local helper definition,
  literal contents including the entire scale table, GOT slots, PLT
  and Location coordinates. The independent panic source differs.
* With a cold hint on missing size the saturation and token unwrap
  blocks have target order. Without it they exchange places. The hint
  is a compilation experiment. All 313 operations including 19 calls
  agree in a separate instruction comparison that resolves RIP
  references, maps local jumps to instruction indices, swaps r12/r13
  over their live ranges and tracks the symbol length, lot count and
  cleanup temporaries. Stack slots +0x10/+0x18 and +0x48/+0x50
  exchange roles. Three independent reload pairs exchange order.
  The default symbol path at 0x58ecd0a spills capacity before malloc
  and sets length afterward. The object keeps length in r12d and
  spills capacity afterward. The checker requires both specific
  initializations. This comparison cannot establish byte identity,
  liveness, aliases or all ABI effects.
* The 32-byte CIE matches. The 88-byte object FDE differs from the
  84-byte target in length, code range, one CFA advance and four
  trailing zero bytes. The 88-byte LSDAs differ in code offsets.
  Decoding all 13 call-site records gives the same instruction
  intervals, landing pads, actions and trailing bytes.

[compare_trigger.py](compare_trigger.py) requires two fresh builds to
agree. It rejects 346 helper and 184 row corruptions including shifted
bindings, altered relocation kinds and addends, missing fields, short
bodies, every helper byte and selected row branches, loads, stores and
cleanup operations. Four Rust tests use synthetic lookup, collector
and kind functions. They cover all direction combinations, missing,
zero and maximum size, saturated outcome IDs, bad indices and decimal
underflow. The helpers, original types, linker, unwinding at runtime
and whole component identity remain open. Next isolate the symbol
length spill across allocation in the caller.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7. No
external Cargo graph. rustc 1.95.0 edition 2024, opt-level 3, overflow
checks, PIE Amount rlib and PIC staticlib, ThinLTO, four codegen units,
save-temps. Only independent tests execute.

```sh
d=research/work-items/RE-006-i3915-trigger-row
(cd "$d" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 --edition 2024 --crate-type=rlib "$d/../RE-006-i3915-trailing-text/amount.rs" -o work/libamount.rlib
rustc +1.95.0 --edition 2024 -Coverflow-checks=yes --extern amount=work/libamount.rlib --test "$d/trigger.rs" -o work/trigger-test
work/trigger-test
python3 "$d/compare_trigger.py" >work/trigger-row.log
diff -u "$d/offline.log" work/trigger-row.log
objdump -d -Mintel --start-address=0x58ecac0 --stop-address=0x58ed0e1 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a22ef0 --stop-address=0x5a2301b artifacts/node/115/hl-node
```
