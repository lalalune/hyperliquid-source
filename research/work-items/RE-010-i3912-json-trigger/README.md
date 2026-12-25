RE-010 i3912: compact JSON serializer of the Order action's Trigger
==================================================================

Issue #3912, component action-wire. Target: Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual
addresses. The node was only read, never executed.

Result
------
One function, 0x2762a10..0x2762b7a (362 B, whole .eh_frame FDE), is rebuilt from source in crate/ and is
equal to #115 outside its 14 relocation fields (verify.py; output in offline.log). It is a partial
reconstruction of the Trigger wire in the sense that three callee destinations are not shown equal by content:

- +0x18 call 0x41c57f0, the decimal-string conversion of triggerPx. #115 has its own digit loop there; the
  crate's decimal() only stands in for an out-of-line callee of the same signature (u64 -> String, panics
  above i64::MAX).
- +0x63 call 0x259ef80 and +0xf1 call 0x25947d0, the compact serialize_field writers for the bool and the
  Tpsl value. They are out of line in both builds; their bodies are not compared here.

Observations (offline.log)
- Field keys read by the node body: isMarket (8 B at 0x459100), triggerPx (9 B at 0x5f7007), tpsl (4 B at
  0x45a054), written in that order, with '{' and '}' written inline; the String triggerPx is freed with
  jemalloc's sized dealloc (GOT call with edx=0).
- Only caller: 0x25ba0a7, inside 0x25b9e40 (compact serde_json externally tagged variant writer that writes the
  "trigger" key and then calls this function).

Source shape that decides the bytes (inference from the control)
- Trigger is Copy and serialised through serde(into = "TriggerWireSerde").
- The From impl must read is_market and tpsl before the call to decimal(); #115 loads both as one 16-bit word
  before the call. Writing the struct literal in field order (is_market, decimal(trigger_px), tpsl) reads tpsl
  after the call and gives 374 B (negative control at the end of offline.log).
- The global allocator is tikv-jemallocator 0.6.0 (prefixed jemalloc), as in #115.

Build: rustc 1.95.0 (crate/rust-toolchain.toml), serde 1.0.229, serde_json 1.0.154, thin LTO, 16 codegen
units, vendored sources from src/ via [patch.crates-io]. The structs A, B and C give the field writers extra
callers so that they stay out of line; they are a build device, not a claim about the node.

Reproduce: python3 -B research/work-items/RE-010-i3912-json-trigger/verify.py [--build]

Unknown: the real name and module of the node's TriggerWireSerde type and of the decimal conversion callee.
