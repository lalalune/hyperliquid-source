# RE-010: node #115 exchange in-place collect into Result<Vec<u64>, BigErr>

Issue #3914 (found on the l1-shared part list; the caller is `exchange`, the function is the sysroot generic, so the
window carries `dependency: rust-alloc`). Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is only read, never executed.

**Question:** what produces the 463-byte function at `0x5960c50`?

**Result:** `alloc::vec::in_place_collect::from_iter_in_place` (rustc 1.95.0) for a collect of
`Vec<(String, String)>` into `Result<Vec<u64>, BigErr>` through a map closure with four captured references.
Compiled from `harness/`, the body matches #115 instruction for instruction: all 439 bytes outside the 24 relocation
bytes are equal (443 of 463 raw-equal), and every relocation resolves to the expected target function or GOT slot.

#H Source shape

```rust
specs.into_iter()
    .map(|s| register(ctx, *addr, *n, s, ["Yes".to_string(), "No".to_string()], *px))
    .collect::<Result<Vec<u64>, BigErr>>()
```

`register` and `BigErr` are stand-ins with the target layouts (`Result<u64, BigErr>` is 112 bytes with the tag in the
first u16; the node uses the niche value `0x1a2` for Ok). Their bodies do not reach the compared function.
Harness profile: opt-level 3, overflow checks, thin LTO, **codegen-units = 2**, jemalloc.

#H Observations (target)

- The only direct caller is `0x50f8f90`, already registered as
  `<Result<Vec<u64>, BigErr> as FromIterator>::from_iter` (exchange, RE-010-i3919-exchange-from-iter-and-clone-wave2).
- The in-place loop calls the out-of-line try_fold at `0x5867d20`. That try_fold reads 48-byte elements, allocates
  the strings `Yes` and `No` (`66 c7 00 4e 6f` stores `No`), and calls `0x55d8810` for each element.
- The cleanup path calls `0x594ae30`. In the linked harness the same call goes to
  `drop_in_place<GenericShunt<Map<IntoIter<(String, String)>, _>, Result<Infallible, BigErr>>>`, whose body is
  instruction-identical to `0x594ae30` (161 bytes, offline.log). That window is already registered with an
  `IntoIter::drop` label of the same layout.
- `0x5961140` has the same shape but calls another try_fold (`0x58683b0`, which calls `0x55d7010`). It is not
  registered here: putting a second closure in the harness changes how rustc merges the units, and neither a second
  module nor a second crate reproduced both bodies at once. It is left to the differing-callee copy job.

#H Build observations (offline.log)

- codegen-units = 2 gives 463 bytes and the match. With 4, 8 and 16 units the `IntoIter` drop sits in another unit,
  so its call keeps an unwind edge and the body grows a terminate pad (469 bytes). With 1 and 3 units the function is
  inlined into its caller. The codegen-units value is a build device for this harness, not a claim about the node.

#H Unknowns

- The real names of the registrar (`0x55d8810`), the element type and the captured values; the `Yes`/`No` sides
  suggest a binary outcome, but this packet does not prove what the registrar does.

#H Reproduce

```bash
python3 research/work-items/RE-010-node115-exchange-outcome-in-place-collect/verify.py
(cd research/work-items/RE-010-node115-exchange-outcome-in-place-collect && sha256sum -c MANIFEST.sha256)
```
