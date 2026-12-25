# RE-012-i11358-account-class-transitions: what #115's account class setter does after its checks

- Component ID: RE-012 `hl-node` integrated node ([#11358](https://github.com/lalalune/hyperliquid-source/issues/11358)), action execution.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` `c4b272603c`. No reference source for the node.
- Claim status: observation for the interpreted outcomes in `observations.txt` and `vectors.tsv`; inference where labelled.
- Scope included: the two transition paths of `0x2c767d0` (FDE `0x2c767d0..0x2c774c0`, 3,312 bytes), from `0x2c76d9e` and
  `0x2c771ac` to the reply word. This is the rest of the FDE that
  [RE-012-i11358-account-class-setter-admission](../RE-012-i11358-account-class-setter-admission/README.md) left open.
- Scope excluded: the callee bodies listed under Hooks, the hl-node state that would hold a written class, every byte window
  and every progress gate.

## Question

The admission packet stops at the first instruction of a transition. Its next question was "the transition at `0x2c76d9e` for
mode 1 (disabled), the first one a user can reach from class 0". What does each transition check, what does it write, and
what reply does it give?

## Observations

Registers on entry to the transitions: `r14` reply, `r13` exchange, `r15` account, `rbx` caller, `bpl` mode, `ecx` the class
from `0x2a8a770`. Reply words are named from the reply table in
[RE-010-node115-action-error-replies](../RE-010-node115-action-error-replies/classes.tsv) (tag = word).

1. **Into portfolio margin (flag set, mode 4).**
   - The caller's volume comes from `0x4716880(exchange+0x3c58, caller)`, `0x29dfea0` and `0x294bcd0`. Note that it is the
     *caller*, not the account.
   - The account value comes from slot `0x64e7b60(exchange+0x80, account, exchange+0x3ad8)`. A negative value panics with
     the 43-byte unwrap message (`0x2c7749b`).
   - For each perpetual DEX record (+0x7c8, count +0x7d0, stride 0x510), `0x4716be0(record+0x60, account)` or the lazy
     default `0x64fda80` goes to slot `0x64e6d20`. The record's term is that value as f64 times the f64 at +0x4e0. A
     non-finite product gives 0; otherwise it is converted with saturation. `i64::MIN` panics (`0x2c7748e`, negation). The
     term is clamped to ±`i64::MAX / 100`.
   - Terms and the account value are summed with saturating addition. Each saturation calls slot `0x64e4ea8`.
   - If the volume is below +0x790 (unsigned) and the sum is below +0x798 (signed), the reply is `0x187`, "Portfolio margin
     requires account value of ${} or total volume of ${}." Its words +8 and +0x10 are f64 +0x790 / 100 and f64 +0x798 / 1e6.
2. **Out of unified account (flag set, class 3).** When `0x2c774c0` (open positions, orders or TWAPs, per the reply text)
   is true, the reply is `0x182`, "Cannot disable unified account with open positions, open orders, or active TWAP orders".
3. **Into or out of portfolio margin (class 4, or flag set and mode 4).** These checks run in order:
   - `0x2c774c0` true gives `0x183`, "Cannot modify portfolio margin with open positions, open orders, active TWAP orders,
     borrows, or assets supplied to earn".
   - The holdings come from slot `0x64e6498(exchange+0x670, account)`.
   - When entering class 4: `any_open` (slot `0x64e7ef8`) true gives `0x183`. Then users +0xb90 ≥ limit +0x788 gives
     `0x18b`, "Too many portfolio margin users".
   - When leaving class 4: the predicate in slot `0x64e7190` true gives `0x183`.
4. **The write.** The row is located through the index at +0x968:
   - hash `0x2b6e540` with keys +0x9a0/+0x9a8;
   - find `0x26fe6d0(+0x980)`;
   - entry `0x26f6bd0`, which yields an occupied row, or a vacant entry carrying the key.

   The old byte +0x3c of that row is read, then the mode is stored there. These follow, in order:
   - Mode 4 increments +0xb90, saturating.
   - An old class 4 decrements it, saturating at 0.
   - If the account is in the set at +0x3ca0, `0x2a8cc70(exchange+0x3f0, account)` is called. The set has an inline compare
     for length 1 and the hashed lookup `0x4717440`/`0x3ed25b0` otherwise.
   - Into or out of class 4: `0x2a88c90(exchange, account)`.
   - Unless the mode is 1: `0x2c37ee0(exchange, account, mode, 5 if mode is 3 else 6)`.
   - The reply is `0x1a2`.

So mode 1 (disabled) from class 0 or 2 checks nothing more. It writes class 1, calls `0x2a8cc70` only for a member of the
+0x3ca0 set, and replies `0x1a2`. Mode 3 from class 0 or 2, on either the user or the agent path, likewise writes and calls
`0x2c37ee0(.., 3, 5)`.

## Method

`verify.py` runs the function's own bytes in `tools/x86_115.py` from the entry to the return, with the admission state of the
earlier packet (no vault, no deployer match). It covers 2,972 cases:
- all 14 transition entries (flag set: modes 1, 3, 4 from every other class; flag clear: mode 3 from classes 0 and 2);
- the open exposure check, both holdings predicates, four user count/limit pairs (including saturation at `u64::MAX`),
  occupied and vacant index entries, and five set shapes (empty, one member, one other, hashed hit, hashed miss);
- 23 threshold sets for mode 4 from classes 0 to 3. These cover the edge of each comparison, the unsigned volume compare, the
  lazy default records, non-finite factors, the cap and its negative, saturation of the sum, the `i64::MIN` term panic and a
  negative account value.

Every hook checks its arguments. All results equal `model()`. Fifteen one-byte changes to the target are each detected: the
mode, class and reply constants, both threshold branches, the record arguments, the count increment, the clamp, the
non-finite test and the one-entry set length. `vectors.tsv` holds the 1,244 distinct rows.

## Implementation

`src/hl-node/src/block_actions/account_class.rs` gains `transition(facts, class, mode, flag)` with `TransitionFacts` and
`Transition`. Its test reads `vectors.tsv`. The test checks that every row is a `Transition` under `admit`. It then compares
the reply, the 0x187 payload, the written class, the user count, the three calls and the number of saturation reports.

Four source faults each fail that test:
- the decrement removed;
- the record argument keyed on mode 4;
- the second holdings predicate also read on entry;
- the non-finite guard removed.

`hl-node` still refuses a block with a transition (`block_actions::abstraction`). This is an inference about what is needed
for safety, not #115 behaviour. hl-node keeps no persistent class per account. The facts that the hooks stand for are not
mapped to hl-node's ledgers: volume, account value, DEX values, holdings, the set at +0x3ca0, and what `0x2a8cc70`,
`0x2a88c90` and `0x2c37ee0` change.

## Reproduce

```sh
p=research/work-items/RE-012-i11358-account-class-transitions
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- account_class abstraction
(cd $p && sha256sum -c MANIFEST.sha256)
```

`offline.log` holds the results. Tools: Python 3.12.3, GNU objdump 2.42 for reading only, rustc 1.95.0.

## Limitations

- The callee bodies are hooks. In particular the meaning of the volume map +0x3c58, the account value slot, the DEX value
  slot and its record +0x148, and the two holdings predicates rests on the reply texts and the cited packets, not on their
  own bytes. The units (volume / 100, value / 1e6) are those of the 0x187 payload only.
- What `0x2a8cc70`, `0x2a88c90` and `0x2c37ee0` do is not interpreted.
- No hl-node block now applies a transition. Next question: `0x2c37ee0` with 5 and 6 and `0x2a88c90`, the state changes
  that a mode 3 or 4 transition makes beyond the class byte.
