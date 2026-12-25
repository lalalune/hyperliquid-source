# RE-005 · Node #115 clearinghouse batch fold 0x2703230 (unmatched extent-mismatch candidate)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Issue #3929 (serialization part list p01). Component dex-registry (owner table RE-001: lead
component:dex-registry, rule inlined-location; the unwrap Location is l1/src/dex_registry/clearinghouses.rs).
Not serialization code.

## Result (records.json, offline.log)

| Extent | Node bytes | Rebuilt bytes | Node instrs | Rebuilt instrs | Mnemonic LCS | Operand-exact LCS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x2703230..0x27039e1 | 1969 | 1974 | 381 | 380 | 302 | 85 |

Not a match: the lengths differ, so the window is registered with comparison_mode extent-mismatch and
counts only as a comparison. No gate changes. The LCS figures use difflib with autojunk off.

## What the code is (observation from the target bytes)

<vec::IntoIter<Order> as Iterator>::fold for
orders.into_iter().enumerate().map(closure).collect::<Vec<Result<R, Error>>>()
(rdi = IntoIter {buf, ptr, cap, end}; rsi = the fold closure: SetLenOnDrop {&len, local_len} and the
Vec pointer at +0..+0x18, then the map closure captures state +0x18, &user (20 bytes) +0x20,
&Option<Extra> +0x28, &Option<u32> +0x30, &mut total +0x38, and the enumerate count +0x40).

Per 72-byte order (Option<u64> @0, 16 align-1 bytes @0x10, u64 @0x20, time u64 @0x28, 24 bytes @0x30):
- flag = byte@0x10 == 0 && byte@0x19 == 2, computed before the call;
- call 0x2c6a640(out, state, &Action {order, Vec::new(), extra.clone(), &i, &copy of opt, &copy of user})
  returning Result<Done, Error> (u16 tag, Ok = niche 0x1a2, 0x70 bytes); Extra.clone copies a
  Vec<[u64;4]> (alloc len*32, memcpy, no capacity-overflow check) and a 20-byte field;
- total += fee of each 0x278-byte fill (half at +0 or +0x120 chosen by byte @0x274; fee = u64 @half+0x28
  when the u32 @half+0x20 is 1), overflow reported through a GOT call (0, Location qtys/mod.rs) then saturated;
- if opt is Some(v) and done.flag (@Done+0x51): total += 0x2c2e060(state, v, time, user, done.v @+0x38, &Small);
- block = state.blocks[time / 10000] (Vec at state+0x7c0, 0x510-byte elements) via
  .get(..).ok_or(Error 0x156).unwrap(): the eager Error is dropped through 0x44e0810;
- Ok(0x2d3abc0(&done, block)) is written to the output slot, then Done is dropped (0x2775db0); an Err is copied out.

## Source (src/main.rs) and what it reproduces (inference from trial builds)

Stand-in types (names unknown; a generated Error enum of 418 variants so Ok takes niche 0x1a2). The
callees (handle, settle, fee2) are stand-ins with trivial bodies; only the fold is compared. Layout
facts needed to place fields as #115 does: Order starts with Option<u64> (its u64-tag niche puts it
first and keeps the 16-byte align-1 Kind second); the first Kind field is a 3-variant enum and the
others are plain bytes; the fee half has two Option<u64> before the fee enum; the fill flag is a u8;
State nests its leading fields in an inner struct so the blocks Vec stays at +0x7c0.
Shape choices that move the build toward #115: the ? operator on the handle result (Done dropped as
Done, no Result tag re-check), the fee sum as a non-inline helper in another module (no per-iteration
IntoIter.ptr write-back), struct-literal temporaries &{*user}, &{*opt}.

Residual (offline.log, compare.py --diff): the rebuild copies Done (0x58 bytes) out of the Result
slot before use; #115 uses the slot in place. Stack-slot offsets differ throughout (operand-exact LCS
85), and the saturating add after the overflow call is a branch in the rebuild and a cmov in #115.

## Reproduce

    bash build.sh $TMPDIR/bch          (rustc 1.95.0, thin LTO, codegen-units 16, jemalloc)
    python3 compare.py --generate $TMPDIR/bch/release/chfold
    python3 compare.py --check         (no build; recomputes records.json from rebuilt.bin)
    python3 compare.py --diff

The same shape appears unregistered at 0x2703da0, 0x5864200, 0x5862ea0, 0x58655d0 and 0x5864c60
(worker notes); they are not compared here.
