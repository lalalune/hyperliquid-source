# RE-006 #3911 · The blocking forwarder's capture 0x5a5ba50 without compiler flags

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is linked or run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux. No `-Cllvm-args`.
- Claim: the drop function of the capture, 123 bytes, equals #115 outside relocation fields; its unwind record and exception table are equal.
  No registry entry and no gate changes here.

## Question

[forward-capture](../RE-012-i3911-forward-capture/README.md) matches this function with `-force-import-all -inline-threshold=225`. Without the
first flag it got 128 bytes. The [identity closure](../RE-012-i3911-transport-identity-closure/README.md) lists it as a build with a flag.
What does the flag stand in for?

## Result

**For which crate owns `Arc::drop_slow` of the meter's counter.** No flag is needed ([records.json](records.json), [results.tsv](results.tsv)).

The five extra bytes are a landing pad of its own for that call. The compiler leaves it out if it knows that the call cannot unwind, and it knows
that only from the body of the callee. `drop_slow` is `#[inline(never)]`:

- rustc does not compile it again if an upstream crate already has a copy for the same type, and
- thin LTO does not import it, except with `-force-import-all`.

In the earlier probe the counter is `Arc<AtomicU64>`, which the message crate and the links crate use too, so the copy is theirs. Here the
capture is in a library crate that is the only one to use its counter type, and the body is in the same unit. #115 calls it through a GOT slot, as
a library crate does for a function that it exports.

Control ([shared.json](shared.json), built and checked by `--rebuild`): the same program with the counter type of the message crate gives 128 bytes.

## Limits

- `AtomicUsize` is a choice of the harness: any type that no upstream crate uses would do. The real counter type is not known.
- The number of units (8) and the 20 unrelated functions are choices as well. In a trial, 7 of 27 layouts gave the function.
- Names, words without a drop and the grouping of fields are inferences of the earlier packet, whose layouts are used unchanged.
- Relocation fields are not placed here.

## Ready for the registry

The row is in a shard of another worker and is not changed here. The flags can go from its label and from `builds.tsv` of the closure.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-forward-capture
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # both programs twice, about twenty seconds
    python3 -m unittest tests/test_transport_4of4_dec24_forward_capture_115.py

[offline.log](offline.log) is the output of the second command.
