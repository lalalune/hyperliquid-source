# RE-010 #3924: SpotSend key selection, recording-router copy at 0x59d9bb0

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

One complete FDE, `0x59d9bb0..0x59d9ca6` (246 bytes), first-party `action-dispatch`.

## Observations

- The key selector router at 0x4e0fd10 (FDE ends 0x4e10079) indexes table 0x915b34 by the
  action tag minus 0x86. Entry 29 (SpotSend) is the arm at 0x4e0fed7, which advances the
  input by eight and calls 0x59d9bb0 at 0x4e0fede.
- 0x59d9bb0 has the same length as the direct-router selector 0x245b8c0
  ([RE-010-node115-dispatch-low-spot-keys](../RE-010-node115-dispatch-low-spot-keys/README.md)).
  Outside the five call fields the two bodies differ only in the displacement of the
  disabled-flag test: `cmp byte [rdx+0x42ac]` there, `cmp byte [rdx+0x4e1c]` here. The
  difference, 0xb70, is the recording-router state shift recorded in
  [RE-010-node115-class-gated-wrappers](../RE-010-node115-class-gated-wrappers/README.md).
  `verify.py` checks this byte for byte against the node.
- The call fields bind the same destinations as the twin: token lookup 0x46dbba0 (GOT
  0x64e50f8), BTreeSet collector 0x451e890, `_rjem_malloc` (GOT 0x64df480), memcpy
  (GLOB_DAT 0x64df508) and `handle_error` 0x141e264 (GOT 0x64df498).

## Rebuild

`main.rs`, `lookup/`, `Cargo.toml` and `Cargo.lock` are the twin packet's sources. The only
change is the context layout: the disabled flag is placed at `0x42ac + 0xb70`. The package
is renamed. `verify.py --rebuild` builds it twice with rustc 1.95.0 (thin LTO, 16 codegen
units, jemalloc) and checks that the two builds agree.

| Measure | Value |
|---|---:|
| Bytes | 246 |
| Raw equal | 230 |
| Non-relocation bytes equal | 226 / 226 |
| Relocation fields (rel32, addend -4) | 5 |

The 16 raw differences all lie inside the five call fields, because the compiled function is
linked at a different address. Each field is checked by destination on both sides. The
verifier also rejects redirected fields and a length mutation (11 controls).

## Limits

This matches the selector only. The lookup, collector, allocator and router bodies are not
compared here. The lookup and error layouts are inherited from the twin packet, which states
its own limits. The source names come from that packet and from `src/action-dispatch`; they
are not recovered from the node.
