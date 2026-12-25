# RE-015: foundation crit_msg LazyLock unit initializer 0x150c010 (issue 3909)

Static analysis only: artifacts/node/115/hl-node is read, never executed.

## Observations (offline.log, layout.py)
- 0x150c010 is a 1-byte ret. Its only reference is the RELATIVE word at .data 0x64efe38; the u32 after it
  (0x64efe40) holds 3, the std futex Once INCOMPLETE state.
- The forcing function 0x150ad00..0x150b305 (owner table: lead component:foundation) references
  base/src/crit_msg.rs and "crit msg initialization not applied". It tests the Once word for 0 (COMPLETE) and
  otherwise runs Once::call with &(&0x64efe38), ignore_poison = 1 and the closure vtable 0x63fbfe0, whose call_once and
  call_mut (0x150be80, 0x15005a0) are already registered std windows; that closure tail-jumps through the static first word.
- That is std::sync::LazyLock<T> with the default F = fn() -> T and a zero-sized T: the union holds only the fn pointer
  and the initializer returns nothing.
- Harness (rustc 1.95.0 thin LTO, --emit-relocs): static APPLIED: LazyLock<Applied> = LazyLock::new(|| Applied) with a
  unit struct Applied, forced by LazyLock::force. Its static has the same two words (RELATIVE fn pointer, state 3), its
  force sequence normalizes to the same 10 instructions, and the fn pointer targets
  core::ops::function::FnOnce::call_once (1 B, ret). verify.py: relocation-qualified, 1/1 raw equal.

## Inferences and unknowns
- The type name Applied and the static name are stand-ins; the binary shows only that T is zero-sized.
- A lone ret is byte-identical to every empty function (twin list in records.json). The attribution rests on the
  .data slot and the forcing function, not on the bytes. The forcing function 0x150ad00 itself is not matched here.

## Registered here
0x150c010..0x150c011, component foundation, shard research/byte-windows/fp-foundation-crit-msg-lazy-init.json.

## Reproduce
    RE015_TARGET_DIR=$TMPDIR/cl python3 verify.py --build   (cargo +1.95.0)
    python3 verify.py --check
    python3 layout.py [harness-binary slot force-start force-end]
