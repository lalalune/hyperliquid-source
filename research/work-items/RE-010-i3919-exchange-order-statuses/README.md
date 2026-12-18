RE-010-i3919-exchange-order-statuses
====================================

Status: three node 115 FDEs are relocation-qualified against a first-party rebuild (two clean builds agree):
the serde_json serializers of the order and cancel response payloads (one field, statuses) and the
rmp-serde serializer of the cancel status. Three new windows (component exchange), 912 bytes.
Partial; it does not close the exchange identity gate (3919).

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Window |
| --- | ---: | ---: | ---: | --- |
| 0x518a360 | 214 | 198 / 198 | 4 | node115-i3919-exchange-order-statuses-518a360 (new): OrderData, serde_json |
| 0x518a710 | 214 | 198 / 198 | 4 | node115-i3919-exchange-order-statuses-518a710 (new): CancelData, serde_json |
| 0x518a440 | 484 | 460 / 460 | 6 | node115-i3919-exchange-order-statuses-518a440 (new): CancelStatus, rmp-serde |

- The two JSON bodies are identical outside relocations. They differ in the statuses entry writer:
  0x518a360 calls SerializeMap::serialize_entry 0x5094fe0, whose element writer 0x51899c0 loads the
  field names filled, totalSz, avgPx (order status); 0x518a710 calls 0x507b950, whose element writer
  0x51837d0 loads success / error (cancel status). verify.py checks both chains.
- Their callers are serialize_entry instances 0x5086350 and 0x5088bf0, called from the JSON serializer
  0x4d8e0a0 of an adjacently tagged response enum (type / data). The MessagePack copy of that enum
  (0x4d8fcd0) writes 15 variant names in this order: default, governanceProposal, twapOrder, setGlobal,
  spot, createVault, liquidation, createSubAccount, order, cancel, twapCancel, delayed, trailingStop,
  validatorVote, token. The probe enum uses these names; the other payloads are stand-ins.
- 0x518a440 is CancelStatus (unit variant success, newtype variant error(String)) written through
  rmp-serde: fixstr "success", or a one-entry map {"error": string} through rmp::encode::write_str
  0x57cf5d0. It is called from 0x52a7b90 (unregistered) and from the rmp-serde collect_seq window
  node115-w20-rmp-serde-c-52b2a30.
- Negative result: the rmp-serde OrderData / CancelData serializers (0x518a280, 0x518a630, 222 B each,
  called by tail jump from the rmp Compound::serialize_field instances 0x4e0d3c0 / 0x4e0d4c0) are not
  reproduced. In this probe they are built into Compound::serialize_field at codegen-units 2, 4, 8, 16,
  32 and 64 and with an opaque serializer argument; offline.log shows only the JSON instances remain
  out of line.

Inferences
----------

- The response enum is the reply to exchange actions (order and cancel statuses); the payload types are
  attributed to exchange on that basis. Its serializers 0x4d8e0a0, 0x4d8ead0 and 0x4d8fcd0 are unregistered,
  so the attribution is an inference.
- OrderStatus in the probe is a stand-in; only its serializer symbol is referenced by the matched bodies.

Unknowns
--------

- The real names of the payload structs and the response enum.
- Why the target keeps the rmp-serde payload serializers out of line.

Reproduce
---------

    python3 research/work-items/RE-010-i3919-exchange-order-statuses/verify.py
