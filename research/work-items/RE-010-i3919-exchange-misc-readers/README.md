# RE-010 #3919: ExchangeMisc and PriorityTracker readers, node #115

- Component: exchange. Partial evidence for #3919; no gate change is requested.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Addresses are static ELF VAs with exclusive ends. Static comparison only; nothing captured or built is executed.

## Question

RE-010-i3919-exchange-state-readers left the MessagePack readers of `ExchangeMisc` open (2,604 against 2,593 bytes and
11,570 against 11,499). Which source fact is missing?

## Result

Five complete unwind extents, 33,921 bytes, equal to the compiled harness outside the recorded relocation fields.
All five come from one build.

| Extent | Bytes | Equal before linking | Reader |
|---|---:|---:|---|
| 0x1a72dd0..0x1a75abb | 11,499 | 10,794 | `ExchangeMisc`, MessagePack `any_inner` |
| 0x490d9b0..0x491069b | 11,499 | 10,807 | second copy |
| 0x1811f10..0x1812931 | 2,593 | 2,454 | `ExchangeMisc` from bytes, `visit_seq` |
| 0x47e97f0..0x47ea211 | 2,593 | 2,451 | second copy |
| 0x1eba6d0..0x1ebbd39 | 5,737 | 5,315 | `PriorityTracker`, JSON `deserialize_struct` |

## The missing fact

`ExchangeMisc.sog` has a default that reads a clock value in milliseconds. In the harness of the state readers a time before
1970 gives zero. Here it is an error (`u64::try_from(..).unwrap()`), so the call can unwind.
[stage.py](stage.py) applies this single change to a copy of that harness. RE-009-node115-abci-exchange-misc-json found the
same for the JSON reader 0x1e64c80 from its landing pad. The panic text is not compared, so the exact form of the error is
an inference.

`PriorityTracker` needs no change. Its reader was not registered before because it takes the hash seeds of
`RandomState` through a thread-local offset at +0xaf6. The object has `mov r13, [rip+GOTTPOFF]`; the linker rewrote it to
`mov r13, -0x450`. `tools/byte_progress.py` checks that rewrite as the named relaxation `gottpoff-ie-le`.

## Comparison

[replay.py](replay.py) uses the shared [census checker](../RE-008-alt-state-decoders/census.py): equal extent length, equal
bytes outside relocation fields, and an operand check of every field (jump tables arm by arm, constants by value, function
references at function starts, relocated data in relocated sections). First-party credit also needs the record's name in the
operands: `struct ExchangeMisc with 12 elements`, `struct PriorityTracker with 5 elements`.

Controls ([offline.log](offline.log)):

- The unchanged state reader harness, same features and codegen units, reproduces only 0x1eba6d0. The four `ExchangeMisc`
  extents need the change above.
- One changed unmasked byte in each saved body must fail the comparison.
- The unit test moves each extent by one byte in both directions; neither is an unwind extent.
- A second build in another directory reproduces every body.

## Reproduce

From the repository root, with Rust 1.95.0, Python 3 and pyelftools. The build uses vendored crates offline and takes about
three minutes.

```sh
p=research/work-items/RE-010-i3919-exchange-misc-readers
bash $p/build.sh work/misc
python3 -B $p/replay.py --verify work/misc/deps
python3 tools/run_tests.py --only tests/test_exchange_misc_decoders_115.py
```

Build: ThinLTO, 10 codegen units, overflow checks, v0 symbols, no-op linker, features `rmp json book exchange sizes walk-lo`.
The by-value map consumers of the harness (`walk-lo`) are build devices, not claims about the node.

## Limits

- Callees and data are compared per extent. A referenced callee is only checked to be a function start.
- The second JSON reader of `PriorityTracker`, 0x40f0560 (5,883 bytes), is not equal. It loads the two seeds with separate
  moves and calls a 1,374-byte helper (0x434eb30) where the harness has the reader of `Wei` inlined differently.
- Unwind records and exception tables are not compared here.
