# RE-001 #3917: LazyLock initialiser for a RwLock<HashMap> static (0x154d2a0)

Bridge worker packet for issue #3917; the function belongs to `foundation`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

`probe/src/main.rs` (MIT) declares

```rust
static LOCKS: LazyLock<RwLock<HashMap<u64, String>>> = LazyLock::new(|| RwLock::new(HashMap::new()));
```

with `parking_lot` 0.12.3, the jemalloc stub in `probe/support`, rustc 1.95.0, opt-level 3, overflow checks, 16 codegen
units and thin LTO. The closure, reified to the `fn() -> T` that `LazyLock` stores, compiles to a 101-byte
`FnOnce::call_once` shim. It matches the complete #115 FDE 0x154d2a0 outside its five operands, relocation-qualified:
75 bytes are equal outside the operands, and `verify.py` rejects all 101 single-byte flips and the removal of each operand.
It is not raw-equal. The raw differences are the operand fields and the three-byte IE->LE rewrites at the two TLS sites.

| Operand | #115 value |
| --- | --- |
| 2 x `R_X86_64_GOTTPOFF` of std `RandomState::new::KEYS`, relaxed by the linker (`gottpoff-ie-le`) to `mov rbx, imm32` and `lea rdi, [rdi + imm32]` | thread-pointer offset -0x450 at both sites |
| 2 x PC32 into one 32-byte constant, the empty `RawTable` | 0x63fdc98; its first word is relocated to 0x450150, the 16 `0xff` bytes of hashbrown's empty control group, and the rest is zero |
| PLT32 call | 0x15d2e70, std `thread_local` lazy `Storage::get_or_init_slow` for `KEYS` |

## What the bytes show, and what they don't

* Observed: the shim writes a zero word at +0, the empty table at +8..+0x28 and the two `RandomState` keys at +0x28,
  then increments k0 in the thread-local. `.rela.dyn` has `R_X86_64_RELATIVE` at 0x64f00b0 with addend 0x154d2a0, so the
  shim is the initial `fn` value stored in a `LazyLock` whose data starts at 0x64f00b0. The `Once` word follows at 0x64f00e8.
* Observed: 0x1546aa0 (owners table: `foundation` lead) tests the `Once` at 0x64f00e8 for 0 (std futex `Once` COMPLETE), then reads the word
  at 0x64f00b0 with the parking_lot `RawRwLock` shared-lock fast path (`state & 8`, `state >= -16`). See `offline.log`.
* Inferred: the lock is a parking_lot `RwLock` (an 8-byte state word initialised to 0), and the map uses std `RandomState`.
* Unknown: the map's key and value types and the static's name. They don't change these bytes: `HashMap::new()`
  writes the same empty table for every `K` and `V`. `u64` and `String` are stand-ins.

## Check

`python3 verify.py` compares the committed body (`bodies.bin`) and operands (`records.json`) with #115. `--build`
compiles the probe twice and requires the committed output (needs the cargo registry cache for parking_lot 0.12.3 and
`lock_api`/`parking_lot_core` as pinned in `probe/Cargo.lock`). `offline.log` holds the commands and their output.
