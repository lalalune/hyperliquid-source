# RE-008 / #3926 · Node #115 serde newtype Deserialize forwarders (7 × 17 B)

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only; the
captured binary is read, never run.

## Observations (verify.py output, offline.log)

Seven complete .eh_frame FDEs of 17 bytes each have the shape
lea rdx,[rip+name]; mov ecx,len; jmp 0x47a1da0. The PC32 field points into .rodata at the
type name and the immediate equals its length:

| FDE | name literal | component registered |
| --- | --- | --- |
| 0x4d6dbd0 | 0x9160e5 Nonce | consensus |
| 0x535ea20 | 0x924d0a Round | l1-shared |
| 0x535eb60 | 0x924d16 BridgeEpoch | bridge |
| 0x537f6e0 | 0x924f08 FpDecimal | l1-shared |
| 0x53d4a10 | 0x925483 Decibps | l1-shared |
| 0x5913df0 | 0x93800f Oid | orderbook |
| 0x5a0f570 | 0x93a73f TwapId | orderbook |

0x47a1da0 is already registered as rmp-serde 1.3.0
<&mut rmp_serde::decode::Deserializer as Deserializer>::deserialize_newtype_struct
(dep-vendored-crates-06.json); verify.py checks that label. These are the only seven
direct jmp sites to 0x47a1da0 in 0x4000000..0x5c00000 (offline.log).

probe.rs (rustc 1.95.0, opt-level 3, one CGU, PIE) emits each forwarder as a 17-byte
function with one PC32 (name literal) and one PLT32 (callee) relocation. For all seven:
non-relocation bytes 9/9 equal, the linked prediction (literal VA and callee VA written into
the two fields) equals the target bytes, two compiler runs are identical, and flipping any
one bit fails unless it falls in a relocation field (17 controls per window).

## Result

7 new windows, 119 bytes, relocation-qualified and linked-equal. The overlap scan was empty
before registration. Nonce (0x4d6dbd0) is the only one the residual ledger attributes to
consensus; the other six were first registered in fp-serialization.json and have since moved
(see Inferences).

## Inferences (not proven by bytes)

- Each function is the serde_derive expansion for a one-field tuple struct
  (Deserializer::deserialize_newtype_struct(d, "Name", __Visitor)) instantiated for
  &mut rmp_serde::Deserializer. probe.rs is a minimal stand-in for serde and rmp-serde,
  not the real crates; it fixes only the calling shape (sret in rdi, deserializer in rsi,
  &'static str in rdx/rcx, ZST visitor).
- One callee body serves seven visitors, which suggests identical-code folding of the
  per-visitor monomorphs. Not checked here.
- Each window is credited to the component that holds the reviewed Visitor::expecting
  windows of the same type (BridgeEpoch: bridge; FpDecimal and Decibps: l1-shared; Oid and
  TwapId: orderbook) or its codecs (Round: l1-shared since 2026-12-23, when its Debug and visitor windows had moved there by type path
  `l1::node_types::round::Round`, RE-008-node115-consensus-owner-corrections). Deserialize for Oid also has four
  registered action-wire windows, so that type's home is the least certain. Until 2026-12-17 the
  six were credited to serialization by neighbour attribution only. None of them uses the
  bincode fork. See
  [the owner review](../RE-005-node115-serialization-codec-closure/README.md).

## Reproduce

python3 -B research/work-items/RE-008-node115-newtype-deserialize-forwarders/verify.py
