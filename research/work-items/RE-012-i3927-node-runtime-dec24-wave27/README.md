# RE-012 #3927, dec24 wave 27: count of recorded peers outside a set (1 FDE, 943 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x4fabf60` (node-runtime in `RE-012-node115-node-runtime-function-inventory`, 943 bytes) equals one compiled
  function outside the relocation fields, over its complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.
- `transport-peer-count-115` has the behaviour as a tested Python rule list and says that Rust was still missing. This
  packet adds the Rust.

## Observed

- The first field of the owner is an `Arc` of a `parking_lot` `RwLock` around an ordered map with 4-byte keys. The map is
  a ring of 24-byte rows or a B-tree. The function takes the read lock and counts the keys that are not in a
  `BTreeSet`, with a saturating add. It releases the lock on return and on unwind.
- The caller `0x5a628d0` (open) compares the count with a limit at `0x5a62cdd`.

## Method

Two details of the source decide the last 15 of 252 instructions:

- The set lookup is a closure that takes the address by value. With the lookup written in the loop, the counting block is
  placed before the loop header, and in #115 it is after the lookup.
- The map iterator is a struct around the two-variant enum, not the enum itself. This puts the zero extension of the
  B-tree root flag after the choice of the length. With a bare enum it comes before, and one `mov sil,cl` is missing. A
  bare enum with the variants in the other order is further off.

## Inferred, not established

- That the source has this spelling, and all names. That the owner is a rate limiter is an inference of
  `transport-peer-count-115`. The type of the 16 bytes after each key is not known; two `u64` stand in.
- The B-tree step `0x5135900` is out of line in #115. The harness forces that with `inline(never)` and does not compare it.
- `show` and the `filler!` functions only shape the codegen units. Eight units are used; four give the same body.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of `_Unwind_Resume`
and `lock_shared_slow`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires the committed
body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural corruptions.

## Registration

The window of this packet is not registered at present. `node-runtime-peer-count-wave35` registered `0x4fabf60` first, as
an unmatched candidate (322 bytes differ). Two windows on one function would count its bytes twice. The match here still
holds and its window can come back when that candidate is retired.
