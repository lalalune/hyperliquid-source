# RE-010 node115 outcome status apply (issue #3919)

Compiled from source: three 273-byte #115 functions, `0x2c26b80`, `0x555d200` and `0x555d320`
(exchange; owner table `RE-001-node115-function-owners`: component:exchange, lead). The rebuilt body
equals each target outside relocation fields (819 bytes, 719 raw-equal, 0 other differences;
`offline.log`). The callers are `0x2c20a90`, `0x5552cc0` and `0x5551d00`.

## Observations (target bytes)
- Arguments: rdi = state (the callees get `state + 0x438`), rsi = `&A`, rdx = an `Option<B>` passed by
  pointer, None when word 0 is `0x8000000000000000` (the constant is kept in rbp for the main path and
  the first cleanup pad).
- `A`: 0xb0 bytes at +0x10 are copied to the stack and passed by pointer; +0xc0 is passed as a u64;
  +0 and +8 are passed in two registers (loaded after the copy). The caller `0x2c20a90` builds `A` from
  an unaligned buffer (u64 at +0, a byte at +8, 0xbf bytes from +9), so the real type of the
  16-byte head is not known.
- Both callees are reached through GOT slots: `0x64e7af8` -> `0x3c03ff0`, `0x64e7b00` -> `0x3c04430`
  (same slots in all three copies). `0x3c04430` clones the two byte buffers of its third argument,
  so it takes it by reference.
- For Some, B+0x50 is passed as a u64 and B[0..0x50] is moved to the stack, passed by pointer and
  dropped inline afterwards: byte buffers at 0 and 0x18, a BTreeMap at 0x38 (`0x24722c0`).
  Cleanup pads drop the moved value or, if the first call unwinds, the Option, both through
  `0x2cac0c0` (exact copy of `node115-structdrop-3d89540`).
- `0x555d200` and `0x555d320` call `0x5242f10` and `0x5644370` instead of `0x24722c0` and
  `0x2cac0c0`; those bodies are equal after masking relocations (730 and 58 bytes), so all three
  copies are the same source. `verify.py` resolves every relocation of every copy in the target.

## Source shape (inference)
`harness/src/lib.rs`: `fn apply(&mut self, a: &A, opt: Option<B>)` calls `m1(a.key, a.p, a.v)`, then
`if let Some(B { id, mut inner }) = opt { m2(id, &mut inner) }`.
Stand-ins: all names and field meanings, the bodies of m1/m2, `P = {u64, u64}`, `V = [u64; 22]`,
`BTreeMap<u64, u64>` (so the 730-byte map drop is not reproduced here).

Build devices (described so nobody reads them as facts about the node):
- m1/m2 are in another module (another codegen unit). In the same unit LLVM sees their attributes
  and removes the 0x50-byte copy.
- m2 takes `&mut`. With `&` the cleanup pad drops the original Option instead of the copy.
- m1 is called through an inlined wrapper with parameter order (key, v, p). A direct call loads the
  pair before the 0xb0 copy; a `let v = a.v` local gets the order right but does not share the stack
  slot with the later copy (frame 0x108 instead of 0xb8).
- The pattern binds `id` before `inner`; the other order loads B+0x50 after the copy.

Negative results (same harness, `cargo build --release` with thin LTO, jemalloc, 16 codegen units;
probe runs, not logged here): everything in one module gives 211 bytes (copy removed); `opt.take()`
294-295 bytes (stores None back); `Option::map` with a closure 309 bytes; direct `m1(a.key, a.p, a.v)`
286 bytes; a `let v` local 275 bytes.

## Reproduce
    python3 verify.py --rebuild --self-test   (rebuilds the harness, checks every record, runs controls)
    python3 verify.py                          (checks records.json / bodies.bin against #115 only)
