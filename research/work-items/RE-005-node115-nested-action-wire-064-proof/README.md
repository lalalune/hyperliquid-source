# RE-005 #3912 | Listener projection of a signed-action envelope

Worker nested-action-wire-064. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e` plus this packet.
The sole change is this analysis, verify.py, offline.log and their manifest.

## Question and evidence boundary

Does the listener's compact result use the same bytes as the signed-action
decoder at its digest boundary? The adapter manifest under
`src/node115-noop-preimage/permutation-adapter` only names the independent
`node115-sponge-permutation/lib.rs` source. The parent calls permute directly.
No production Cargo dependency follows from that arrangement. The link here
is through the actual update and finalize calls to the production permutation.
The registered permutation, update and finalize have 0 raw differences across
3,241 bytes according to the catalogue. No registered window intersects
[0x36ac200,0x36ac41c) at the tested base. The seed catalogue is empty.

Prior RE-001-node115-consensus-listener-peer-admission covers the earlier
class and budget choice. RE-017-node115-replay-bundle-wire and
RE-017-node115-replay-signer-owner establish the separate decoder context.
RE-001-node115-part-foundation-24-proof and RE-001-node115-noop-preimage
supply the update and short finalize interpretations. The new binding is
the intervening compact caller and its projection, including the comparison
to the other decoder. No duplicate helper credit is proposed.

## Observations

* At 0x2af90af the listener takes the object at stack+0x458 and supplies
  object+0x18 and +0x20 as RSI and RDX. Call 0x2af90c7 uses RELATIVE
  0x64e7518 → 0x36ac200. The listener tests the returned word against 0x1a2.
* All 106 instructions of this 540-byte FDE are checked. Unsigned n > 134
  corresponds to the peer's n >= 135. Short inputs write word 0x8a and
  return. On the longer path both call 0x38f6320 after staging word 0x8b.
  Both load two consecutive 32-byte groups starting at input+n−65, reversing
  each independently by swapping eight-byte chunks and reversing chunk order.
  The final byte is unchanged. These 65 bytes become the second argument
  of 0x1536a90. Its third argument is the two ordered 16-byte digest halves.
* Both pass the original pointer and n−65 to update. Thirteen zero stores
  cover 208 bytes including cursor, then rate 136 and word 1 set the domain
  and phase. Both copy 224 bytes via imported memcpy and request 32 bytes
  from finalize. The four pairs of indirect calls differ at offsets 2 and 3
  each (8/24 raw bytes). Independent RIP resolution gives identical slots
  for each pair. No mask or placement adjustment is used. These are peer
  comparisons, with no independently compiled caller or object relocations.
* Update's full-block site 0x5cda9d3 and finalize's padding site 0x5cdae14
  both resolve via 0x64ecb70 to 0x5cda380. Given the established helper
  contracts, n=135 gives 70 absorbed bytes, n=200 gives 135, and n=201
  first fills the rate exactly before final padding. Thus a one-permutation
  assumption from the short Noop producer cannot cover this consumer.
* After 0x36ac3aa, byte 1 at temporary offset zero yields word 0x7e and
  the qword at +8. Otherwise temporary bytes [1,21) go to result [2,22)
  in pieces of 4,2,8,4,2 bytes and the word becomes 0x1a2. Both paths
  return the original destination. The peer branches onward to 0x36abd0d
  on the latter condition. The compact function has no further calls.

## Interpretation and limits

The compact result is consistent with projecting the recovered 20-byte
identity from the same envelope before full action decoding. This does
not establish action validity, message origin, runtime reachability or
acceptance. Assume valid slices, normal helper returns, SysV preserved
registers and ordinary memcpy semantics. Recovery and the preparatory
helper are opaque. No target execution, signing or cryptographic testing.
The listener and peer checks are selected sequences. Direct branch targets
and conditional fallthroughs are checked against decoded starts, without
resolving indirect jumps or proving every instruction reachable.

The initial all-local branch assertion failed in 0x38f6320. Four external
jumps go to actual separate FDE starts 0x38f6c90 and 0x38fcfe0. The log
retains them. An initial operand check also expected hexadecimal 0x9 where
Capstone renders decimal 9. The final verifier handles this spelling.
No coverage registration or gate change. Coordinator candidate for further
source comparison is 0x36ac200, with 540 bytes of compiler identity open.

## Evidence

- Change types: non-ui
- Test results: make doctor and make verify passed on the base (39 imports, 16,109 manifests). Packet commands below. Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU readelf 2.42.
- Proof of change: verify.py compares readelf -wf with work/index/node-115-fde.tsv and resolves .rela.dyn. Five detached corrupt inputs must fail at their own operand checks without hash rejection.
- Runtime logs: offline.log contains static verifier output. Catalogue rows reflect replay checkout.
- UI video: N/A
- Benchmarks: N/A
- On-device testing: N/A

From the repository root on the tested revision run

```sh
p=research/work-items/RE-005-node115-nested-action-wire-064-proof
python3 "$p/verify.py" >work/replay064.log
cmp "$p/offline.log" work/replay064.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
