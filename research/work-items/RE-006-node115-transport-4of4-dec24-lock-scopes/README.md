# RE-006 #3911, RE-001 #3906 · Four lock scopes with an owned environment

- Component: `foundation` (`LockId::track` of `base/src/lock_id.rs`); one of the four is the callee that transport still missed.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. The harness has no registry package.
- Claim: four windows, 10,407 bytes, are registered as equal. 14 of their 329 fields are read from #115. No gate changes.

## Question

[RE-001-node115-foundation-lock-vec-scope](../RE-001-node115-foundation-lock-vec-scope/README.md) rebuilt 0x4f122c0 and 0x4f152a0 up to one landing
pad: #115 loads the thread-local offset again (`mov rax, -0x1180`), the probe kept it in r14, 16 bytes less. It found the same in
0x4f18bd0 and left the cause open. 0x4f152a0 is the only function that transport calls directly and that had no window. What is the cause?

## Finding

The stack is copied for the "recursive lock" message by a function that takes the borrow **by value**:

```rust
fn snapshot(held: Ref<'_, Vec<LockLocation>>) -> Vec<LockLocation> {
    held.as_slice().to_vec()
}
...
let stack = snapshot(held.borrow());
```

The borrow then ends inside that function, also when it unwinds. Compiled forms of this one line, against 0x4f152a0:

| Form | Bytes | Instructions that differ |
| --- | ---: | ---: |
| **`snapshot(held.borrow())`, by value**, with or without `#[inline]` | 2,613 | 0 |
| `held.borrow().as_slice().to_vec()`, the earlier probe | 2,597 | 6 |
| `snapshot(held)`, taking `&RefCell<..>` | 2,613 | 6 |
| `snapshot(&held.borrow())`, taking a slice, `#[inline]` | 2,597 | 6 |
| `HELD.with(..)` around the copy | 2,533 | hundreds |

About 70 other forms, unit counts and compiler flags did not match either. The 32 lock scopes whose environment owns nothing match with the new form as
they did with the old one, so they do not contradict it and do not support it.

## Result

| Window | Bytes | What the environment owns | Called operation |
| --- | ---: | --- | --- |
| 0x4f122c0 | 2,613 | a `Vec` of 24-byte elements with a destructor | 0x4fcb590 |
| 0x4f152a0 | 2,613 | same | 0x4fcac10, from the transport worker 0x4e47900 |
| 0x4f18bd0 | 2,602 | `Option<(&_, Arc<_>, String, _)>` | 0x4fcbe60 |
| 0x4f23720 | 2,579 | rows of 40 bytes, or a value that 0x5245460 drops | 0x4fcc810 |

Code, FDE, CIE, personality and exception table are equal ([records.json](records.json), [results.tsv](results.tsv)). In 0x4f18bd0 the
`Arc::drop_slow` is called through the GOT. That follows if the shared type is dropped in an upstream crate as well, because rustc
then uses that crate's copy.

## Placement

[placement.json](placement.json) has each field with its rule, [placed.bin](placed.bin) the filled bodies.

| Rule | Fields | Meaning |
| --- | ---: | --- |
| `neighbour` | 311 | the same symbol of the same compiled object has one address in all 32 lock scopes outside the four windows |
| `neighbour, by name` | 4 | the same without the symbol hash: `from_iter` over an iterator type that differs per scope |
| `read` | 14 | read from #115: the called operation (8), the destructors of the environment (5) and one GOT slot of `drop_slow` |

The windows are not read for the first two rules, and no neighbour disagreed. For the read fields only the kind of the destination is checked, and that
one symbol has one address in a window.

## Limits

- The spelling is inferred from the code. Another function that consumes the borrow would compile the same.
- The elements, the job, the rows and the operations are stand-ins with the layout, size and drops that the scope shows. In 0x4f23720 the second
  arm is a `BTreeMap` in #115, since 0x5245460 is registered as the destructor of one. With a `BTreeMap` in the harness I did not get
  the scope, so its drop is an opaque function here.
- Nothing is claimed about the called operations.
- `src/node115-base/src/lock_id.rs` is not changed: other packets derive their probes from its text.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-lock-scopes
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice, some seconds
    python3 -m unittest tests/test_transport_4of4_dec24_lock_scopes_115.py

[offline.log](offline.log) is the output of the second command.
