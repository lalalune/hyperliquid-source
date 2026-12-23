# RE-006 #3915 · Paired gate totals consumed by two #115 ratio sites

Orderbook boundary, worker nested-orderbook-033. Linux AMD64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `0010df541247368a9c7a766b44da5b31c066b551`. All addresses are ELF VAs.

## Finding

The numerator sums individually rounded-up terms. The denominator sums
individually truncated terms. Either error suppresses division, even when the
other total is zero. Only two successful results with denominator zero take
the 1.0 default.

RE-006-node115-gate-callee already counted both slot calls. The sibling
search recorded tree lookups. The exchange liquidation model describes
one side of a different body at 0x2d27720. This packet connects the two
results of 0x5a090d0 through both direct caller sites to the actual division
and its fallback. The referenced gate at 0x434f790 already has catalogue
entry node115-fp-claim-value-434f790. The child manifest under
src/node115-priority-three/gate-scaler is dependency-free and the parent
manifest does not link it. Here ratio.rs is an independent test adapter
linked directly to that child. No parent Rust production call is inferred.

## Observations

GNU readelf decodes four actual .eh_frame ranges. Capstone decodes each
from its entry to its exclusive end. offline.log retains their hashes, the
whole 856-byte helper, selected gate rows and both consumer slices. The
helper's normal CFG reaches 205 of 207 instructions assuming calls return.
The two skipped rows are alignment NOPs.

* Input RSI holds two pointer/count pairs at +8/+16 and +32/+40. Each
  16-byte item supplies the index at +0 and amount at +8. RDX on entry
  gives the context. Both loops select through context+0x6c8. The sentinel
  path uses 0x35bf460 and base + position*0xb0. The other uses 0x4556410,
  checks the returned offset against context+0x6e0, adds the head and
  conditionally subtracts capacity once, then uses base + slot*0xb8 + 8.
  Both load the factor from selected element +0x10.
* At 0x5a091f9 and 0x5a09391, RDI/RSI/RDX carry amount/index/factor.
  R8 is context+0x90, so the gate reads base/count at context+0xb0/+0xb8
  and scale bytes at base + index*0x158 + 0x48/+0x49. ECX is 1 then 0.
  Both RIP operands resolve to slot 0x64e71b8 whose RELATIVE addend is
  0x434f790. Using the existing gate rule, each term divides amount times
  factor by 100 times ten to the byte difference, with ceiling then floor.
* RAX unequal to 1 gives code 7. Lookup miss gives 9. Otherwise RDX
  accumulates with a carry branch to a diagnostic and saturation on return.
  Empty sides give zero. First-side errors still flow to the second count
  check at 0x5a0927c. Stores at 0x5a09404..0x5a09419 write tag/code/total
  at +0/+1/+8 and +16/+17/+24. Only error codes on failure and totals on
  success are meaningful.

| Caller FDE | E8 site | Input / output relative to RSP | Either tag bit set | Zero denominator join |
| --- | --- | --- | --- | --- |
| 0x54a9c70 | 0x54b4852 | 0x160 / 0x250 | 0x54b4c69 | 0x54b48d1 |
| 0x54b66b0 | 0x54c0ddb | 0x120 / 0x1e0 | 0x54c11dc | 0x54c0e5a |

Both pass [rsp+0x18] as context. After the tag checks, XMM3 starts at
1.0 from 0x4592b0. Nonzero +24 selects the conversion sequence. Interleaving
each unsigned qword's low and high dwords with 0x43300000 and 0x45300000
from 0x451210 builds two doubles. Subtracting the lanes at 0x450170 removes
2^52 and 2^84, leaving low and high*2^32. Adding them converts the unsigned
total to binary64. DIVSD at 0x54b48cd / 0x54c0e56 divides +8 by +24.

## Replay from checkout root

```sh
p=research/work-items/RE-006-node115-nested-orderbook-033-proof
make doctor
make verify
bash "$p/replay.sh" >work/033-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

replay.sh records tool versions and exact rustc invocations. offline.log
omits the final blank test-runner line. Five synthetic tests cover separate
rounding, zero totals, independent errors, large unsigned sums and a host
scale error. In-memory flips at 0x5a091f0 and 0x5a09393 change the rounding
immediate and slot displacement after authentication. Both must fail the
inner decoder checks. No target execution.

## Limits

The Rust projection assumes valid storage, normal diagnostic return and
default floating-point rounding. Lookup is supplied by the test. ScaleError
is a host control for native panic paths. Caller verification covers the
local branches only. No source type, trade direction, price/time ordering,
full liquidation path or ABI equivalence is established. No Rust byte match,
normalization, membership or gate credit. Candidate for coordinator review
is the paired reducer 0x5a090d0..0x5a09428 and its two incoming edges.
Next trace the producer of the two input lists before assigning domain names.
