# RE-008 / #3926 · Node #115 derive(Serialize) for the consensus enum MsgConcise, serde_json value Serializer (0x4ec8a50, 430 B)

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the
captured binary is read, never run, and the harness binary is built but never run.

## Observations (verify.py and variants.py output in offline.log)

- 0x4ec8a50..0x4ec8bfe is one complete .eh_frame FDE (430 B) with one direct caller, 0x510fd4a,
  inside FDE 0x510fbe0 (782 B).
- The body switches on word 0 through a seven-entry jump table at 0x9180cc: a first word with
  the top bit set selects variant index tag xor 0x8000000000000000, any other first word is the
  dataful variant (index 1, payload at +0); the other payloads are passed as +8.
- Every arm is one call (sret result, name, name length 10, variant index, variant name, variant
  length, payload reference on the stack). The strings it passes, read from #115 .rodata, are the
  type name MsgConcise and the variants Tx (0), Block (1), Vote (2), Timeout (3), Tc (4),
  Heartbeat (5) and HeartbeatAck (6). There is no serializer argument, so the serializer is a
  zero-sized value: serde_json::value::Serializer.
- The cargo harness (rustc 1.95.0, release, lto = thin, codegen-units = 16, overflow-checks;
  serde 1.0.229 and serde_json 1.0.154 from src/node-runtime/vendor, offline, locked) emits a
  430-byte function with the same 342 non-relocation bytes. Two builds give the same body and
  relocations. Flipping any single bit fails unless it falls in one of the 22 relocation fields
  (88 bytes).
- Every relocation field is decoded on both sides and must mean the same thing:
  - +39 lea of the jump table: the 7 #115 entries resolve to function offsets
    [52, 269, 159, 214, 104, 320, 375], equal to the harness table entries;
  - 14 string leas: each #115 string has the same bytes as the harness string at that field
    (the length is the immediate the body passes next);
  - 7 calls: each goes to a distinct complete FDE (0x5104c10, 0x5104f60, 0x5105730, 0x51049c0,
    0x5105980, 0x51062a0, 0x5105e00), one per variant; the harness calls a distinct
    serialize_newtype_variant instance per variant at the same fields. These #115 callees are not
    registered and their identity beyond that is not established here.

## Result

1 new consensus window, 430 bytes, relocation-qualified (342/342 non-relocation bytes equal).
No target bytes are written into the archived body: bodies.bin is the harness body with the
22 relocation fields zeroed, and the section-relative jump-table addend is recorded as 0.
The overlap scan (tools/byte_window_overlaps.py) printed nothing after registration.

## Model and inferences (not proven by bytes)

- Source shape: derive(Serialize) on enum MsgConcise { Tx(..), Block(..), Vote(..),
  Timeout(..), Tc(..), Heartbeat(..), HeartbeatAck(..) }, all newtype variants, serialized through
  serde_json::to_value. The type and variant names are #115 strings; the payload types are
  stand-ins (harness/app/src/main.rs) and only decide which serialize_newtype_variant instance
  each arm reaches. Block must be the dataful variant whose payload carries the niche in word 0.
- The 7 callees are serde_json serialize_newtype_variant monomorphizations (dependency code);
  they are not credited here.
- The caller FDE 0x510fbe0 looks like a serde_json value serialize_field (it moves a pending key
  before the call); the harness models it with a struct field of type MsgConcise.
- Codegen units matter: with codegen-units = 1 the function is inlined into its caller, while 4,
  16 and 64 all give the same 430 bytes (variants.py).
- Attribution to consensus: MsgConcise and its variants (Block, Vote, Timeout, Tc, Heartbeat)
  are consensus protocol messages, and the residual ledger also places this FDE in consensus.

## Reproduce

python3 -B research/work-items/RE-008-node115-msg-concise-serialize/verify.py
python3 -B research/work-items/RE-008-node115-msg-concise-serialize/variants.py
(both need cargo/rustc 1.95.0; the crates come from src/node-runtime/vendor, nothing is downloaded)
python3 -B -m unittest tests/test_consensus_msg_concise_serialize_115.py
