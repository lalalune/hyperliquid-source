RE-012 / 3921: borrowLendUserState reply builder 0x2f0eeb0
==========================================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: the complete FDE 0x2f0eeb0..0x2f0f08e (478 B) matches a rebuilt function outside its 5
  relocation fields (20 bytes): 0 other differences; verify.py counts 459 raw-equal bytes, one of
  them inside a relocation field. The two rip-relative constants (0x451210, 0x450170, u64-to-f64
  conversion masks) are compared by content. Newly registered, component info-api.
- No progress gate is requested.

Observed
--------

- Reached only through GOT slot 0x64e7088 (calls at 0x2a47f0a and 0x2a4806b in 0x2a47db0), which
  RE-012-info-borrow-lend-rows-115 traces to the borrowLendUserState arm of the info server.
- Arguments: result pointer, an unused pointer, state pointers a (rdx) and b (rcx). It calls the
  user lookup through GOT 0x64e6498 with a, then 0x369d2c0 (direct) with the returned map, a+0x58
  and b, into a 48-byte result.
- Result byte tag 1: level 4 and no ratio. Otherwise x = +8 is compared unsigned with +0x28, +0x20
  and +0x18 (levels 0, 1, 2, else 3); the ratio (+0x18 as f64) / (x as f64) is computed
  unconditionally and is present when x != 0.
- The returned map is iterated with the merged 9-word L1Map iterator plus captures (b, a) and
  collected by 0x2eed480 (window node115-info-borrow-lend-rows-2eed480) straight into result +0x10.
  Then the level byte at +0x30, the ratio tag at +0 and the ratio at +8 are stored, in that order.

Inferred (source shape that reproduces the bytes)
-------------------------------------------------

- The 0x369d2c0 result tag is compared with 1 by byte and not reduced to a 0/1 test, so the type has
  at least three tag values; the stand-in Sum { Ok(S), Fail, Other(S) } (repr(u8)) treats every tag
  except 1 alike. A two-variant Result gives a different body (0.609, variants/two-variant-result.rs).
  What the other tags mean is not established.
- The ratio is written as if x == 0 { None } else { Some(y as f64 / x as f64) }; then_some gives
  another instruction order (0.977, variants/eager-then-some.rs).
- The reply struct is declared with the level first, then the ratio, then the map: field stores
  follow declaration order (0.969 with the ratio declared first, variants/declared-ratio-first.rs).
- Level names, the 48-byte row and the 32-byte position are stand-ins. The level values are
  consistent with the API health field and the ratio with healthFactor, but neither name is shown
  by this function.
- Build devices: L1Map in its own module (so from_iter is a direct call in another codegen unit),
  0x369d2c0 modelled as a non-inlined private wrapper (direct call), executable thin-LTO link.

Reproduce
---------

    python3 verify.py --self-test
    python3 verify.py --rebuild --self-test

rebuild_match.py is the copy in RE-012-i3921-l1map-option-clear-2f0ed60 with one more change: an
unsized local label in a mergeable constant section (.LCPI* in .rodata.cst16) is compared over one
section entry instead of the rest of the section. Scratch variant scores in offline.log are
instruction-text similarity ratios, not byte comparisons.
