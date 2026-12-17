# RE-004 #3908 · Perpetual admission after the final tick

Assets on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0ef4c7c8e91b0256a488343ea27140a2789c494d. Independent MIT Rust in
src/node115-assets/src/perp_admission.rs, exported in lib.rs.

## Reproduce

Run at repository root with rustc 1.95.0, Python 3.12, Capstone and binutils
as logged. Only reconstructed code runs. Temporary builds use work/.

```sh
q=research/work-items/RE-004-i3908-spot-meta-and-px-diff/perp-band-admission
bash "$q/replay.sh" >work/band.log
cmp work/band.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: check_order_prices stops at the limit tick. The new
admit_order_prices continues through activation, exemption and deviation.
For a valid plain selector 0, limit 50000, oracle 100000 and distance 0.5,
the old boundary returns success. The new boundary passes inactivity but
rejects the lower edge with 0x63 and 50. Selector 1 with activation 0
instead returns 0x78 and byte 0, even for an exempt owner.

Runtime logs: offline.log gives ELF VA ranges, complete FDE body hashes,
selected caller bytes, full helper instructions, GOT resolutions, source
hashes, vectors and comparison digests. The caller at 0x28946b0 preserves
raw +0/+9 at stack +14/+13. Conversion at 0x25da0b0 keeps kind 2 and
selector, otherwise converts the trigger. At 0x2894df8, AL other than 2
blocks all except plain selector 0. The unshifted trigger is saved before
zero-lot bypass and restored after the relative call at 0x2894cbe, then
stored at stack +40. Plain orders store the oracle there. At 0x2894e3c
the caller supplies limit in R8, that reference in R9, owner in RCX and
state +0x4220 in XMM0. The band and key bodies already have registrations.
See RE-004-order-band-gates-115 for the arithmetic and RE-010-node115-order-group-admission/band-terminal
for a sibling caller. Field names are inferred.

## Implementation and comparison

Test results: 44,130 comparisons per profile. Use all 5,949 family 1
input/answer pairs from RE-001-mixed-tuple-threshold-115 with seven routes
each. Check the scalar projection against its existing standalone Rust
crate too. The independent oracle uses the sealed answers and target
comparison order, including the two different equality rules. Test zero
reference, NaN, neighboring doubles, all eight keys, 160 key near misses,
earlier rejections and zero lots. Eight oracle mutations disagree. All 36
asset tests pass per profile. Initial exact prior replay failed on local
linked placement only. The diff is retained, the previous comparator checks
the new operands, and every other line including the 30,004-case caller
and 9,441-case gate results matches. No historical log was changed.

## Results and limitations

The API expects resolved metadata, valid wire kinds, account authorization
and default binary64 arithmetic. No raw object construction, complete error
buffer, account logic, original compiler claim, new window or gate.
Next compare the full activation helper and its two layout relatives.
