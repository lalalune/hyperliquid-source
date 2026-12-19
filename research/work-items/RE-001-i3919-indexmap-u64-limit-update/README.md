# RE-001 issue 3919 · Dex-registry limit update on a u64-keyed IndexMap (0x3694bb0)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. The captured program was never run.

- Component: `dex-registry`. The function was on the exchange-p02 part list (issue 3919) only because of its address,
  and the owner table gives it to the exchange lead by proximity. Its only references are three indirect calls through
  GOT slot `0x64e6be8` at `0x28d77ce`, `0x539686b` and `0x53a168b`, inside the handlers `0x28cd7a0`,
  `0x538cd30` and `0x5397b50`, which RE-001-node115-function-owners gives to dex-registry.
- Claim: the complete .eh_frame FDE `0x3694bb0..0x3694d26` (374 B) compares relocation-qualified with one Rust 1.95.0
  build of [main.rs](main.rs): 348/374 raw, 346/346 outside seven relocation fields. Every destination is checked in
  the target: three direct calls to FDE starts, two GOT slots of `panic_bounds_check`, and two references to the
  `indexmap/src/map/core/entry.rs:202:26` Location (line and column equal to the build). One new window.

# Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

    d=research/work-items/RE-001-i3919-indexmap-u64-limit-update
    python3 "$d"/verify.py
    CARGO_TARGET_DIR=work/lu cargo +1.95.0 test --release --offline --locked --manifest-path "$d"/Cargo.toml
    python3 tests/test_indexmap_u64_limit_update_115.py
    sha256sum -c "$d"/MANIFEST.sha256

The build setup, vendored sources and `verify.py` come from
[RE-001-i3920-dexreg-asset-settings](../RE-001-i3920-dexreg-asset-settings/README.md) (opt-level 3, overflow checks,
ThinLTO, indexmap 2.7.1, hashbrown 0.15.2, jemalloc, v0 symbols). `verify.py` builds twice from empty Cargo homes,
requires identical builds, compares the function and rejects eight corruptions. One change: the bounds-check Location
is a promoted `anon.*` symbol that the function unit only imports, so `verify.py` reads its bytes from the unit that
defines it. [offline.log](offline.log) is the raw output (workspace prefix and cargo warnings removed).

# What the body does

Arguments: `self` (map at `+0x10`, SipHash keys at `+0x48` and `+0x50`), a `u64` key, and three 16-byte
three-state arguments (tag 0 keep, 1 clear, otherwise set the payload): two in registers, the third on the stack.

1. `entry(key).or_default()` on an `IndexMap<u64, V>` with a 32-byte `V`: hash `0x47172c0`, `IndexMapCore::entry`
   `0x3ed6350`, `insert_unique` `0x3ec76d0` (default value all zero). The entry is created even if step 3 fails.
2. The first argument updates the word at `V+0x10`, the second the word at `V+0x18` (clear writes 0).
3. If the new `V+0x18` is non-zero and below the new `V+0x10`, return error tag 4 without storing anything.
4. The third argument updates the `Option<u64>` at `V+0` (clear writes the None tag and keeps the old payload word,
   set writes `Some`). All four words are stored and the result is `Ok(())`, tag `0x11` of a one-byte error enum.

# Source choices that the bytes decide

These are negative results from probe builds made while writing the packet; they are not in offline.log.

- Working on a copy (`let mut new = *v; ...; *v = new`) with an in-place `apply(&mut field)` helper is what loads
  the old optional word before the second dispatch and keeps its payload on clear. Computing new values with a
  `resolve(cur) -> T` helper or plain `match` expressions gave 369 to 397 B bodies with swapped registers.
- The third argument goes through `into_option() -> Option<Option<T>>`; an in-place `match` tests tag 2 first.
- The bounds test is `let nz = hi != 0; if (hi < lo) & nz`. The short-circuit form, `&` in either order and a dozen
  other spellings gave the same length with the operands of the final `test r8b, dil` swapped or the flags reordered.
- The `exercise()` users of u64-keyed maps (as in the dex-registry packet) keep the SipHash helper out of line.
  They are scaffolding and not claimed.

Names (`Owner`, `Limits`, `Update`, `LimitError`) are stand-ins; only offsets, widths and control flow are
evidenced. What the three words mean (for example lower and upper limits) is not established.
