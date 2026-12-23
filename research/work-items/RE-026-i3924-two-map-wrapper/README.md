# RE-026 i3924: action-dispatch two-map argument wrapper 0x2c506f0 (1 window, 694 B, partial: 5 unproven destinations)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **action-dispatch**. Static analysis only; the node binary was never run.

## Result

`crate/` (MIT; crates `wp` and `ext`, rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units, the
`node115-base` L1Map source and the jemalloc ABI shim of RE-002-node115-deps-wave-join) rebuilds `wp::wrap`. The node FDE
0x2c506f0..0x2c509a6 (694 B) equals it outside its 8 relocation fields (`offline.log`: raw output of `verify.py --write` and
`--build`). 5 destinations are stand-ins and are listed as unproven: the parser (GOT 0x64e7c80 -> 0x4528e00), the inner
call 0x2c509b0, `_rjem_sdallocx` (GOT 0x64df4a0) and BTreeMap `IntoIter::dying_next` 0x2447830.

```rust
pub fn wrap(e: &mut Exchange, flag: bool, x: &Spec, o: &Other, y: &Spec, ctx: &Ctx) -> Result<Out, Error> {
    let a = parse(x, ctx)?;   // Result<L1Map<u64, [u64; 2]>, Error>, other crate
    let b = parse(y, ctx)?;
    inner(e, flag, a, o, b, ctx)
}
```

## Observations

- Callers: 0x2bf1e90 (3,012 B) and 0x2c47660 (23,689 B, the action dispatcher). Both ignore rax after the call.
- The parser writes a 0x70-byte u16-tagged result; tag 0x1a2 is Ok and the 32-byte L1Map follows at +8. Rows are 24 bytes
  (u64 key, 16-byte value; dealloc size cap*24, jemalloc flags 0).
- The inner callee 0x2c509b0 (4,344 B) uses book best prices, rust_decimal and L1Map<u64, 16 B> insert/retain; it is not
  reconstructed here, so the types `Exchange`, `Spec`, `Other`, `Ctx`, `Out` are layout stand-ins and the names are ours.
- 0x55be990 and 0x55bec50 have the same shape (694 B each); they are left to the copy job and not registered here.

## Build devices (probe builds in this run; not part of offline.log)

- With `wrap` called through an address-taken fn pointer the rebuild keeps `mov rax, rbx` before ret; two direct
  never-inlined callers (`call_a`, `call_b`) remove it as in the node.
- The node inlines `BTreeMap::drop` of the first map; the rebuild does so only with a second never-inlined consumer
  (`rows`: `into_iter().collect()`), as recorded in the shared findings.
- `inner` must use its reference arguments opaquely, or LLVM promotes them to scalars and the call sequence changes.
