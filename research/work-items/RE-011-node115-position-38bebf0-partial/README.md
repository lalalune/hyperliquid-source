# RE-011: node 115 perp position read helper 0x38bebf0 (PARTIAL, not byte-equal)

- Component: evm (issue 3918). Target: Linux x86-64 hl-node 115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Unrebased ELF VAs. Static only.
- Claim status: **partial**. Localizes the function to one differing instruction; the compiled bytes are not
  equal (651 B target, 653 B build). No window is registered and no gate changes.
- Callers: the position precompile entries (see RE-011-i3918-precompile-routing/position-inputs and the
  perp_read comment in src/evm/src/precompiles.rs). Callers are not part of this packet.

## Observations (offline.log, verify.py)

- 0x38bebf0..0x38bee7b is one .eh_frame FDE of 651 bytes, 147 instructions, 9 direct and 5 GOT calls.
- Arguments: rsi/rdx a slice of 0x510-byte rows, rcx a 20-byte key (copied to the frame at entry), r8 an id n.
  dex = n / 10000 (magic 0xd1b71759 >> 45) and asset = n % 10000 (imul 0x2710).
- If dex is out of range or asset is not below the row length at +0x10, it builds error tag 0x64 with n as
  its u64 payload, calls 0x46de430(out, &error, false), copies the 24-byte result to the return slot,
  drops the error (0x3d57b80) and returns tag byte 2 at +0x1c.
- Error tag 0x156 (unit) is built and dropped (0x44e0810) on each successful row lookup; the miss path
  compares a copy of it with 0x1a2 (the Ok niche), so the error enum has a u16 tag and 0x1a2 variants,
  is 0x70 bytes and 16-byte aligned (movaps copies).
- On success: user lookup 0x4716be0 on row+0x60 with the key copy; on a miss the lazily initialised static
  0x64fda80 (Once word 0x64fdaf8) is used. Then GOT slot 0x64e7b48 is called with (out, user state, n, row).
  Its result's byte 0 (0 or 1), u32 at +4, u64 at +8 (used only when byte 0 is 1), u64 at +0x10 and u64 at
  +0x30 are stored to the return slot at +0x1c, +0x18, +0x10, +0x00 and +0x08.

## Inference

The function is Result<Out, String>-like: Out {a, b, c: u64, d: u32, flag: bool} with Err in the bool niche
(tag 2). harness/src/main.rs expresses it as: an eager ok_or(MissingIndex) row getter used twice (once in a
has_asset check, once with unwrap), Err(UnknownPerpAsset(n))? converted by a From impl that calls describe,
a LazyLock default for the user state, and a two-variant enum head (A(u32) / B(u32, u64)) in the callee
result. Names are descriptive stand-ins, not recovered. The key copy at entry is reproduced only because
the stand-in lookup may capture the key (core::hint::black_box inside up::users_get).

## Build comparison

harness/ (rustc 1.95.0, opt-level 3, overflow-checks, thin LTO, no external dependencies; crate up holds
the upstream stand-ins) builds fn position to built.bin (653 bytes; verify.py --rebuild reproduces the
same SHA-256). Against the target, after normalizing branch/call targets and rip displacements:

- 147 instructions each, the same call sequence (direct vs GOT) and the same constants;
- exactly one differing instruction: the target sets al = 2 and jumps to a join that stores al at +0x1c
  (shared with the Ok path); the build stores 2 at +0x1c directly in the error block.

offline.log shows why in the build: in the post-link IR the error block ends with store i8 2,
lifetime.end(error), br, and the lifetime.end blocks InstCombine from merging the two tag stores.
In the target the error value's storage evidently ends earlier, or has no markers. Several other
error-raising and conversion forms (map_err closures, match arms, explicit drop, generic helpers in another
crate, a separate errors crate, return Err(..into())) were tried in scratch builds; none removed this
difference, and they are not reproduced here.

## Unknowns / next

- The source shape that ends the error value's storage before the result tag is written.
- The meaning of the GOT callee 0x42051d0 result fields and of 0x46de430 (third argument false).

## Verify

    (cd research/work-items/RE-011-node115-position-38bebf0-partial && sha256sum -c MANIFEST.sha256)
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-node115-position-38bebf0-partial/verify.py
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-node115-position-38bebf0-partial/verify.py --rebuild
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_evm_position_38bebf0_115 -v
