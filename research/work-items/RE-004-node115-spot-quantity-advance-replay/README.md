# RE-004: machine replay of the #115 spot quantity advance block in `0x2d30eb0` against `advance_side_two`

- Component ID: RE-004 `assets` ([#3908](https://github.com/lalalune/hyperliquid-source/issues/3908)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `01cb3b58f` (see `offline.log` for the full hash). No reference
  source. Adds a test, its vectors and this packet. No library change.
- Claim status: observation for the anchors, constants, call edges and every
  interpreted result. Inference for role names (count, reached, limit, signal,
  queue) and for units (seconds, minutes).
- Scope included: the block `[0x2d31338, call)` of `0x2d30eb0`, FDE
  `[0x2d30eb0, 0x2d3152e)`, from the 12-byte time store to the call at
  `0x2d31455` (signal, `0x2d32af0`) or at `0x2d31517` (queue, `0x24b96e0`). Replay
  through `advance_side_two`, which landed in `558ae8844`.
- Scope excluded:
  - the second lookup and the time selection before `0x2d31338`, whose
    `0x2d31122` order is modelled in `dispatch_quantities`;
  - the 30-second time helpers (`0x64e0f70`, `0x64e0f78`, `0x64e0aa0`,
    `0x64e0fc0`, `0x64e7858`);
  - both callees;
  - every progress gate.

## Question

The landed `quantity-threshold` packet describes the limit as "whole minutes
truncated directly from binary64 seconds, rejecting non-normal quotients". It
checked that rule with an oracle re-coded from decoded operands. Does
`advance_side_two` agree with the instructions for every class of the binary64
seconds, and at the count, reached and limit boundaries?

## Reproduce

Run from the repository root on Linux x86-64 with the hydrated artifact.
`verify.py` uses only `tools/x86_115.py` and the standard library, and reads the
ELF as data. Observed versions: Python 3.12.3, rustc 1.95.0 and 1.94.1.

```sh
p=research/work-items/RE-004-node115-spot-quantity-advance-replay
c=src/node115-spot-scalar-conversions/Cargo.toml
python3 -B $p/verify.py --check   # without --check it rewrites records.json and tests/advance_vectors.tsv
cargo +1.95.0 test --offline --locked --manifest-path $c --test advance_vectors
cargo +1.94.1 test --offline --locked --release --manifest-path $c --test advance_vectors
python3 -B $p/controls.py         # seven planted model errors must each fail the test
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Evidence

Coordinates are ELF virtual addresses. The code bytes are checked through 35
anchors, and both call destinations through their rel32 operands. The constants
are 60.0 at `0x459718`, 2^64 at `0x459090`, 2^63 at `0x459360`, and
`0x1.fffffffffffffp+63` at `0x458d58`. The registers live into the block are
R13 `0xfffffffffffff`, R14 `i64::MAX` and R15 `0xfff0000000000000` (anchors
`0x2d31118`, `0x2d3101b`, `0x2d3110e`). The account pointer at `[rsp+0x38]` is
argument two (`0x2d31077`).

Interpreted behaviour:

1. Time and count:
   - `[rsp]`/`[rsp+8]` are stored at value `+72..+84`;
   - `+64` becomes `count+1`, with INC/CMOVNE selecting all ones on wrap.
2. `+48 >= +8` (unsigned) jumps to the signal.
3. The minute limit:
   - `q = +16 / 60.0`;
   - an `is_normal` mask, `(|bits| - 2^52) >> 53 < 0x3ff`, and a
     positive-subnormal mask, `bits - 1 < 2^52 - 1`, select q itself for
     positive normal, positive subnormal and ±0;
   - every other class (negative, ±inf, NaN) is replaced by 0.0;
   - then a saturating u64 cast clamps at 2^64 and at `0x1.fffffffffffffp+63`;
   - `limit = 2*whole + 1`, or u64::MAX when `whole >= 2^63`.
4. `count <= limit` (JBE) queues 40 bytes: key, time and the account's 20
   bytes. Otherwise it signals `[rsp+0x40] = 2^63 + 2`.

## Implementation and comparison

There are 2,048 cases. The seconds word covers every binary64 class:

| class | count | class | count |
|---|---:|---|---:|
| +normal | 1,223 | −normal | 258 |
| +subnormal | 122 | −subnormal | 87 |
| +zero | 66 | −zero | 93 |
| +inf | 46 | −inf | 35 |
| +NaN | 77 | −NaN | 41 |

The inputs include minute boundaries (59.999999, 60, 119.99…, 120 seconds),
`60·2^-1022`, `60·2^63`, `60·2^64` and above, and ±`f64::MAX`. Half of the
counts sit within ±2 of the limit, and +48 equals +8 or differs from it by 1.

Each case checks:

- the action and the 64-bit payload or 40-byte entry;
- the first argument, and the signal arguments (account, key);
- that all 104 value bytes other than the count and time are unchanged;
- that the result equals an independent Python reading.

`tests/advance_vectors.rs` replays all rows through `advance_side_two`, which
gives the same action and stored value.

Outcomes: 745 reached, 786 over the limit, 517 queued.

Negative controls (each changed results):

- one-byte patches:
  - reached `jae`→`jb` (831 cases);
  - sign `jns`→`js` (298);
  - limit `jbe`→`jb` (248);
  - count `cmovne`→`cmove` (1,998);
  - limit `inc`→NOPs (550);
- divisor data 60.0→61.0 (104);
- six spec mutants: no normal test (21), rounding (56), strict reached (128),
  no +1 (248), inclusive limit (264), wrapping count (51);
- `controls.py` plants seven of these errors in a scratch copy of the crate.
  Each is rejected and the unmodified copy passes;
- `perturbed_rows_are_rejected` flips each row's kind and count.

## Results and limitations

- 2,048/2,048 vectors match. `advance_side_two` agrees with the bytes. Its
  `is_normal` guard is observable: ±inf seconds give limit 1, not u64::MAX
  (21 vectors distinguish it).
- Negative normal quotients reach 0 by two routes: the native mask and the
  model's saturating cast.
- Limits:
  - the time bytes are taken as given (`dispatch_quantities` inputs);
  - the block is entered with the register state that the anchors establish,
    not from the function entry;
  - the callees' effects (`0x2d32af0`, `0x24b96e0`) are excluded.
- No gate requested.
- Next: interpret the time selection `[0x2d30fda, 0x2d31338)` with stubs for the
  30-second helpers, and compare `dispatch_quantities`' `first`/`adjusted`
  choice.
