# RE-007 #3916 · #115 spot guard result and cleanup

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9db3ecb8aeb997a60d0e196669550811521923cf`. MIT static analysis only.
This packet adds the verifier, offline transcript, explanation and manifest.
No captured execution, new Rust, object placement, registry or gate changes.

## Question and prior evidence

What does the caller at 0x3bf4430 return or release after reporting?
RE-007-node115-part-risk-24-proof establishes the inputs through 0x3bf4837.
RE-007-node115-risk-spot-balance-guards documents the guard. Its main.rs
uses the dependency-free opaque/Cargo.toml child at the underflow branch.
The track_caller black_box function supplies a probe ABI only. The registered
foundation reporter has its own evidence. The empty seed list supplies no
names. The catalogue mentions this caller in the scan helper label but has
no implementation window here. The FDE indices come from work/index/node-115-fde.tsv.

## Observations

* The 0x3c6ddd0 result at rsp+16 occupies the two 16-byte chunks below
  guard output at rsp+48. Before iteration the caller saves 2^63 at rsp+8
  by subtracting one from 2^63+1. The normal CFG checks dominance of the
  result setup and this save over the guard call.
* The carry path at 0x3bf4806 and underflow path at 0x3bf4a94 both pass
  EDI=0 through slot 0x64e4ea8 to 0x4524e40. Their RSI records resolve
  separately via ELF relative relocations to l1/src/qtys/mod.rs line 835
  and l1/src/qtys/impl_wei.rs line 6, both column 1. The former resumes
  with carry saturation. The latter compares R14 (requested sum) with
  cleared R15 after return. For a positive sum this produces bytes 01 14.
  The caller forwards 14 hex to output+8 and writes 2^63+1 at output+0.
  For zero the guard stores a zero qword at guard output+8 and tag zero.
  The caller ignores that qword and transfers the entire 32-byte scan
  result to its own output. Both exits return the output pointer in RAX.
* On error the saved 2^63 match calls 0x392e6b0 with rsp+24. Otherwise
  zero skips cleanup and nonzero supplies [rsp+24], 40 times the first
  word and zero to slot 0x64df4a0. Independent peer 0x3cef2f0 selects
  the same cases via NEG overflow and carry, using identical destinations.
* Six LSDA rows at 0x2f6fe0 distinguish the reporter call in the caller
  (pad 0x3bf48c4) from the guard call (0x3bf48c2 jumps to 0x3bf48c4).
  Both save RAX, invoke the peer on rsp+16 and pass the saved value
  to 0x63f0a50. The two inline cleanup calls have no landing pad.
  The uncovered interval 0x3bf480c..0x3bf4824 contains no call.
* RE-007-i3916-risk-relocations-wave1/placed.bin compared without masks
  gives 389/424 equal guard bytes. All 35 differences fall in nine
  four-byte fields, including +0x13b and +0x146. No fields were patched.

## Interpretation and limits

This supports ownership transfer on success and disposal of the same map
on failure or unwind. Tree and contiguous storage names are inferred from
the peer and RE-007-i3912-scan-helper-40b-rows. The two underflow outcomes
are conditional on reaching that branch and normal reporter return.
No claim of live reachability, reporter side effects, complete iterator
semantics or unwinding through the guard itself. CFG checks treat calls as
fallthrough within the FDE and stop at the terminal call at its boundary.
Coordinator candidate for semantic review is 0x3bf4430..0x3bf48df, especially
0x3bf483c..0x3bf48ac and its LSDA. No new compiled window is eligible.

## Replay

From repository root with Python 3, Capstone 5.0.7 and pyelftools 0.32.

```sh
p=research/work-items/RE-007-node115-nested-risk-038-proof
python3 "$p/verify.py" >work/n038-check
cmp work/n038-check "$p/offline.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The control changes the guard landing offset in a private LSDA copy to
0x3bf48c7, a valid boundary that skips saving the exception. The call-site
binding must reject it. The transcript records the unmodified data first.
make doctor passed. make verify failed on the existing RE-008-i3919-order-batch-emulation-115
manifest for src/exchange/src/perp_trade_limits.rs (expected 5cdc9d1c,
actual be244ebe). No full-suite success claimed.
