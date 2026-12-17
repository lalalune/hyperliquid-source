# RE-004 · #3913 · Staking tier discount selector 0x3c154d0 (PARTIAL, not a match)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
FDE extent `[0x3c154d0, 0x3c15802)`, 818 bytes. Listed as an unregistered
core fees FDE in `RE-004-node115-fees-closure/records.json`
(`zero_fee_sys_addr_cmp_0x3c154ee` anchor). No window is registered by this
packet: the candidate is not byte identical.

## Result

[stake_discount.rs](stake_discount.rs) built by [verify.py](verify.py)
(rustc 1.95.0 / LLVM 22.1.2, opt-level 3, overflow checks, 16 CGUs, the
same `-import-instr-limit=40` diagnostic flag as RE-004-node115-referral-volume)
gives an 818-byte body, the same length as the target. 632/818 bytes are raw
equal; 13 RELA fields. The remaining non-relocation differences are register
allocation only (listed in [comparison.json](comparison.json)):

- first tier loop (+0xbf..+0xf1): the target keeps the end-16 pointer in rax,
  the cursor in rcx and the count in rsi; the Rust keeps end-16 in rbx and
  reuses it for the second tier loop on the "other user not found" path
  (the IR shows the second loop exit value reusing the first scevgep);
- volume loop (+0x1fd onward): rbp/r14 swapped (state pointer vs sum);
- second tier loop: Rust hoists `lea -0x10(%r13,%r12)` before the tag test,
  the target computes it after the first-threshold test.

## Observations (target bytes)

- `test cl,cl` on the fourth argument returns `None` (rax=0) when non-zero.
- The first address is compared with `[0xff;20]` (mask 0x453b70) and
  `[0xfe;20]` (0x4543c0/0x455bb0). On a match the own stake is 0.0, otherwise
  the user map at tracker+0xb0 is probed through 0x4716f00 and the f64 at
  user+0x28 is used when the u32 at user+0 equals 1.
- A `Vec<(f64, f64)>` at tracker+0x30 (ptr +0x38, len +0x40) is scanned
  forward: empty or `tiers[0].0 > x` returns None; otherwise the last entry
  whose threshold is not above x gives the rate (`.1`). A zero rate returns None.
- The second address is probed through 0x4716f00. When found, the hybrid
  volume ledger at user+0xa0 is summed (VecDeque::iter 0x4561f70 out of line,
  BTreeMap Iter::next 0x37c6220, checked add, report hook GOT 0x64e4ea8 with
  Location 0x646e990, saturating add). The sum is not used afterwards.
  With tag 1 the stake (+0x28) and a multiplier (+0x78) are taken, else
  (0.0, 1.0) (1.0 from 0x4592b0).
- The same tier scan on the second stake (no tier -> 0.0); the result is
  `Some(max(rate - other_rate, 0.0) * multiplier)` (`maxsd` with 0.0).

## Inferences

- Field names (stake, multiplier, tag) and the u8 flag type are inferences;
  `bool` gives `test ecx,ecx` (one byte differs), a two-variant enum too.
- The tier scan is written as a non-optional cursor over `tiers[1..]`; the
  `take_while().last()` and `position()` forms give different code.
- The hybrid ledger iterator duplicates the Entries/Rows boundary of
  RE-004-node115-referral-volume (0x3c17390) and uses its TokenVolume types
  through `#[path]` includes; that source file is not modified.

## Unknowns

- The source shape that keeps the two tier exit pointers separate (and so the
  target register assignment). Variants tried are in
  [variants.json](variants.json) and replayed by [variants.py](variants.py);
  none changes the residual. Diagnostic LLVM flags tried during the search
  (`-replexitval=*`, `-enable-pre=false`, other CGU counts) did not either;
  they are not part of the replay.
- Callers, the real types, unwind equivalence (not compared).

## Replay

```sh
p=research/work-items/RE-004-node115-stake-discount
python3 $p/verify.py
python3 $p/variants.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the recorded outputs.
