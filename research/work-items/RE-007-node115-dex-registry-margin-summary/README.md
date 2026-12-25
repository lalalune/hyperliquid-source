# RE-007 node #115 dex-registry: margin-mode summary row (issue 3920)

One node #115 function, rebuilt from independent Rust source and matched outside relocation fields.

| window | bytes | raw equal | relocation |
|---|---|---|---|
| 0x4201850..0x42019a7 summary | 343 | 303 | 40 |

## Observations (offline.log)
- 303 of 343 bytes are raw equal; the other 40 are relocation fields. Every single-byte change outside them breaks the match.
- The relocation fields decode (records.json operands) to jemalloc malloc (GOT 0x64df480 -> 0x6355830), the Vec
  collector 0x3d6edd0 (registered by RE-004-i3908-a-perp-amounts), three 16-byte constants (u64 to f64 conversion
  and the 1e6 divisor pair at 0x450e80), handle_error, sdallocx and _Unwind_Resume. These come from #115 and are not credited.
- Control --cfg shared_str (one to_string after choosing the str) gives 302 B. Control --cfg fields_last (variant
  fields declared mode, amounts, a, b) gives 343 B with the stores in another order. Neither qualifies.
- No direct caller: the function is reached through GOT slot 0x64e7b40 from 0x2c300a0, 0x5570660 and 0x5571e70,
  which the owner table leads to dex-registry.

## Source shape (inferred from the bytes)
- summary(src, meta): mode = "Isolated".to_string() when the u32 tag at src+0 is 1, else "Cross".to_string();
  then variant 10 of a response enum (tag word 0x800000000000000a) with a = (u64 at src+0x30) / 1e6,
  b = (i64 at src+0x38) / 1e6 and amounts = meta.named_amounts(rows at src+0x10).
- The variant declares a and b before mode and amounts: rustc places the String and Vec first (offsets +8 and +0x20)
  and the pair at +0x38, while the stores follow declaration order.
- src/amounts.rs copies the RE-004 perp-amount view (src/node115-assets/src/perp_amounts.rs, MIT) without its
  inline(never), so that named_amounts inlines down to the collector call as in #115.

## Unknowns
- The names of the function, the enum, the fields a and b and what they measure. The two values are 1e6-scaled
  amounts (USDC-style); which ones is not established.
- The response enum's other variants; only the niche value and the size are modelled.
- The 8 bytes at src+8 and src+0x28 are unread here.

## Reproduce
python3 verify.py (committed bodies), python3 verify.py --rebuild (compiles the probe, needs rustc 1.95.0).
verify.py differs from the RE-007 set-price-pair copy in one place: a literal in a merged .rodata.cstN section is
compared over one N-byte constant, not to the end of the section.
