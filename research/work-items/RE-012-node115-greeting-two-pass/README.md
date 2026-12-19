# RE-012: two-pass encoder of the typed TcpGreeting write in node 115

- Component: transport, issue 3911. Target: Linux x86-64 node 115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- 1 complete function, 232 bytes (209 raw-equal), newly registered: 0x232b9b0, called twice from the
  registered typed write 0x27013e0 (0x2701491, 0x2701639). It matches outside the relocation fields of the
  compiler and has no literal operands. Its callee 0x2cd8270 (248 bytes) is not matched (see limits).
- Static analysis and compilation only. The captured binary is never run.

## Observations

- 0x232b9b0 allocates exactly 3 bytes, builds the encoder (16-byte configuration from rdx:rcx at +0, Vec at
  +0x10), stores its incoming pointer argument in a stack slot and passes the slot address to 0x2cd8270, then
  returns the Vec or the error (tag 8 = Ok) and frees the buffer on error.
- 0x2cd8270 is `<&TcpGreeting as Encode>::encode` over a Vec writer: it writes the bytes at [T+0] and [T+1] and
  a constant 0, never reads the configuration, and grows the Vec with RawVecInner::do_reserve_and_handle.
- The sizing pass is folded to the constant 3 although the configuration is a run-time value. So the size of
  each field does not depend on the configuration: the tags are written as single bytes (write_u8), not as
  configuration-dependent u32 varints.
- #115 SizeWriter::write (0x5822850) is a `+=` with overflow checks that panics through
  core::num::overflow_panic::add (0x58228fe). The strings "allocation failed" and "size overflow" of the
  repository writers do not occur in the binary ("size overflow" only inside "size overflows MAX_SIZE").
  offline.log has the searches and the disassembly.

## Source

- harness/src/main.rs defines a greeting with the layout of net_utils::gossip::TcpGreeting and encoders that
  write both tags with write_u8, and calls `encode_to_vec_sized_value(&greeting, standard())`.
- src/bincode-fork gains, behind the opt-in feature `node115-writers`, the writers as #115 has them (infallible
  extend_from_slice, panicking `+=`), and `encode_to_vec_sized_value`, which takes the value by value. The
  existing by-reference `encode_to_vec_sized` gives no spill and a different body. The feature is off by default
  and the new code is appended at the end of enc.rs, so no other build changes.

## Inferences and limits

- Not changed: the default writers of src/bincode-fork, the u32 tag encoders of src/net-utils greeting.rs, and
  the by-reference two-pass call in src/net-utils tcp/write.rs. Each change was tried there. Switching the
  writers or the call changes the cleanup table checked by RE-012-node115-transport-message-encode and
  RE-012-node115-transport-shared-encode. The u8 tags make the message-encode greeting driver outline
  `write::encode::{closure}`. Those packets were matched against the current source, so they are left alone.
  offline.log shows both still reproduce with this change.
- 0x2cd8270 is not reproduced: the compiled `<&T as Encode>::encode` is 257 bytes against 248. The target
  reloads [T+1] and the Vec capacity after the first byte store; the build keeps both in registers. offline.log
  has the instruction diff. Scratch builds (not logged) with other codegen-unit counts, inline attributes on the
  three encoders, write_u8 for the bool and a tuple for the last two fields did not change this.
- The callers 0x232baa0 (EvmKvsMsg, 365 bytes) and 0x232bc10 (GossipRpcRequest, 327 bytes) are two-pass
  encoders with the same spill. A scratch build (not logged) with this change did not match them.
- Unwind tables are not compared, and no gate changes.

## Reproduce

    python3 -B rebuild.py              replay the stored body and reject five altered copies
    python3 -B rebuild.py --callees    list the callees
    python3 -B rebuild.py --build DIR  compile (rustc 1.95.0, vendored crates) and compare

rebuild.py uses engine.py of RE-012-node115-state-encoders. offline.log is the output of these commands.
