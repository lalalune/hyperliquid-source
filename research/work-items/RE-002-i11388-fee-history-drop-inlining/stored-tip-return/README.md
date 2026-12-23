# RE-002 #11388 · Stored tip through the fee-history resolver

evm-rpc / reth-rpc-eth-types, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT probe on 88d698b0cdf00ae936cc331e0c2c43594a1a95d6.

## Reproduce

From repository root with work/ present, Linux x86-64, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0, run

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/stored-tip-return
python3 "$d/replay.py" >work/check11388
cmp work/check11388 "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The RE-011 whole-future packet left the height source open. The sibling
poll-tag-flow replay found a tag overwrite. [Raw results](offline.log)
now connect the preceding word comparison to two more complete FDEs.
All addresses are ELF VAs. The analysis follows normal control flow
from entry, treating calls as returning with SysV register preservation.
It walks predecessor edges back to register writes and explicit fixed
stack stores, assuming private spills are preserved across calls and
indirect writes. It excludes unwinding, timing and lock semantics.

* Reader [0x2a3eb60,0x2a3f072) returns R14 through RAX at 0x2a3ef75.
  Both reaching definitions read the qword at [[entry RDI + 0xb00]
  + 0x39d8]. One loads R14 at 0x2a3ec3d. The other loads RAX at
  0x2a3ed26 and spills to rsp+0x50 before reloading R14 at 0x2a3edfe.
* Wrapper [0x2a21c70,0x2a225bd) calls the reader at 0x2a21d2d or
  0x2a22463. The latter preserves the result in R14 across 0x26e2610.
  Both stores at 0x2a22483 and 0x2a22487 dominate the sole RET. They
  produce [3, reader result] at entry RDI. The reader base comes from
  [wrapper RSI + 0x3d8] + 16 on the saved path and direct fast path.
  A possible fallthrough from the indirect call at 0x2a21d1f leaves
  RDI unresolved. No assumption that this call diverges is needed for
  the reader-relative result.
* Poll 0x2a1fd20 passes rsp+0xb0 to the wrapper at 0x2a1fed0. Thus
  normal returns from this call take the equality path at 0x2a1fee9.
  The low byte becomes 9 before drop. The second word is incremented
  and zero goes to 0x2a1ff06. Otherwise the unsigned comparison at
  0x2a200c8 clamps the count at future+0x90 to the incremented value.
  The difference is stored at future+0xc0. Stored tip, count and start
  are inferred roles. The distinct 0x2a1fea4 predecessor is excluded.

## Implementation and comparison

Standalone range.rs builds twice with rustc --edition=2021 -O. Executable
hashes agree. Only the independent probe runs. Its checked addition
and saturating subtraction agree with the checked instruction projection
on 144 pairs, including 12 wrap exits. Counts are inputs at the clamp,
including synthetic boundaries beyond typical upstream limits. The
projection stops at wrap, without inferring a response or error.
Six offset, tag and call mutations fail. Reversing JAE changes 125
results and replacing SUB by ADD changes 116.

## Results and limitations

This resolves a read-side field and normal result layout without
identifying its writer, freshness, original type or complete fork
revision. No code comparison masks, byte registration or progress gate.
The shared make verify run reported a packet digest mismatch for
src/exchange/src/perp_trade_limits.rs. make catalogue-check failed at
tools/byte_progress.py:390 on unpinned evidence. Neither path changed
in this packet. Next resolve the call through 0x64e09a8 and determine
whether the alternate reader argument can reach a normal return.
