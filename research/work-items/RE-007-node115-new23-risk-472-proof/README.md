# RE-007 #3916 · Connect the #115 two-leg selector to scaled multiplication

Worker new23-risk-472, risk. Tested base 989d665b6bf56d0d1cff0bdaa12b744fb720b766
plus the submitted change. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT Rust. Static capture reads only.

## Change and prior work

[Selector](../../../src/node115-risk-spot-price-route/main.rs) previously
returned the first argument through black_box and its test double returned
99. Both builds now use the quote metadata and the existing MIT
[node115-assets kernel](../../../src/node115-assets/src/scaled_product.rs)
through a path module. The two precision bytes replace part of the opaque
prefix. A configurable price fixture allows real arithmetic on both reads.
No dependency or lock change. The existing Book path module and vendored
indexmap 2.10.0, hashbrown 0.15.4 and equivalent 1.0.2 remain in use.
The release ext.rs reader is still an opaque ABI stub.

The seed list was empty. The current catalogue already includes
[the risk selector](../RE-007-risk-spot-price-route/README.md) and
[the standalone product](../RE-004-i3908-b19-wire-asset-and-scaled-product/README.md).
[Assets integration](../RE-004-i3908-assets-rebuild-scaled-product/README.md)
established the kernel and a separate adapter. The new proof connects
these in the actual risk build and tests the path through route. No new
window, ownership or gate credit requested.

## Observations and interpretation

[offline.log](offline.log) includes focused target disassembly, complete
fresh object bodies in hex and all ELF relocation offsets, kinds, addends,
symbol labels and corresponding native destinations. The verifier reads
the indexed FDEs directly from .eh_frame, checks CIE, PC and range,
decodes each whole body and checks immediate jump boundaries.

* GOT 0x64e78d0 resolves to 0x3bf61d0. At 0x3bf639a r14 becomes
  receiver+16. At 0x3bf6415 rbx takes the first list entry. The two
  calls via rbp use GOT 0x64e4e90 resolving to 0x3c11570. The first
  result survives in r13. At 0x3bf6491..0x3bf649d the arguments become
  first result, second result, rbx and r14. The E9 at 0x3bf64ab lands
  at 0x3c201e0. The Rust PLT32 relocation at +732 names the very section
  compared as combine. There is no intervening zero check.
* The callee selects the +8 word in a 32-byte row, then a 344-byte row.
  Bytes +73 minus +72 determine the checked power of ten. Underflow and
  unrepresentable powers converge at 0x3c202c7, whose location resolves
  to spot_meta.rs line 1206 column 57. The quote, wei and size names
  are inferred. The divisor is taken from the original pair's quote,
  even when both prices are zero.
* At 0x3c2022c multiply overflow selects the division retry. Remainder
  branches at 0x3c2030f and 0x3c20330 prefer exact division in argument
  order. Otherwise CMOVA and CMOVAE select the larger for truncation
  and smaller for multiplication. The retry JNO at 0x3c20365 reaches
  the result test. Overflow falls through to zero.
* Raw equality is 754/836 and 397/421. Only four bytes per actual
  PC32, PLT32 or GOTPCREL relocation are excluded for the secondary
  comparison. All native destinations are checked separately. The
  selector still differs in 13 bytes across r8/r9 operands out of 760
  unmasked bytes. All 397 unmasked product bytes agree. No patching.
  Panic location identity across builds, complete CFI, indirect flow,
  hash helper internals, live pricing and final linking remain open.

## Non-UI evidence and replay

Run from repository root with Python, pyelftools, Capstone 5.0.7,
GNU readelf and rustc 1.95.0 on x86_64-unknown-linux-gnu.

```sh
p=research/work-items/RE-007-node115-new23-risk-472-proof
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/replay472
cmp "$p/offline.log" work/replay472
```

The script invokes cargo +1.95.0 test and cargo +1.95.0 rustc with
--locked --offline --release -j2, the assigned manifest and binary,
a fresh target directory and --emit=obj for rustc. Two clean runs agreed.
Six tests include existing suppression, route priority, no recursion and
bounds cases. New controls exercise scale 19 vs 20, underflow after
two zero reads, direct bypass, floor and zero, both exact division paths,
retry overflow, and (2^63+1) times 3 at scale 10 yielding
2767011611056432740 instead of the widened 2767011611056432742.
After digest validation separate private input copies change the tail
destination by one byte and invert JNO to JO. Both fail the comparison.

## Integration limits

Pre-edit make doctor passed. First make verify timed out in packet checks.
Rerun on 8833ec0d4ced1464d27f3c704c078e0b3067a8c1 verified 39 imports
and pinned repositories then failed with
`verify_packets: Packet file digest mismatch: src/node115-frame-stream/src/lib.rs`.
Boat advanced to the tested base with no changes to that file or the
assigned sources. Full suite and catalogue sync deferred to integration.

The prior RE-007-risk-spot-price-route manifest pins main.rs at
2c86e3fc9529b13f081a267c33d14595c16cf7cd4828c443e364632ccfa449a2.
The new source hashes to
41f20b074aaefa1bb69e96eeb52e6ac4e241ba3cea6dc19bdd3c8e6bc11a293f.
This creates an additional stale pin for coordinator reconciliation.
Replay the historical report against the base, since adding panic
locations also changed anonymous section numbering in the legacy object.
Other packets were left untouched as assigned.
