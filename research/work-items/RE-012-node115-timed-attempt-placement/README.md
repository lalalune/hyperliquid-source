# RE-012 | Where do the operands of the timed attempt and its sampler point?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Components `transport` and `foundation`, task RE-012, issue #3906.

The [timed attempt packet](../RE-012-node115-timed-attempt/README.md) rebuilt
`0x47849c0` and left its 30 relocation fields masked. The same build contains the
sampler that the attempt calls, `0x1562120`, which was not registered. This
packet predicts every operand of both. The source is unchanged.

| Window | Bytes | Equal before linking | Operands | Result |
| --- | ---: | ---: | ---: | --- |
| `0x47849c0` timed attempt | 825 | 705 | 30 | raw-equal |
| `0x1562120` sampler | 469 | 405 | 16 | raw-equal |

## Observations

- The sampler takes the remainder of a 64-bit thread-local draw and tests it for
  zero. It uses a 32-bit division when both values fit.
- It reaches the generator at thread-pointer offset -0x4a8 without a call, but
  calls other functions through `.got`.
- The exception tables of both bodies equal those of the rebuilt objects.

## Inferences

The sampler is `rand::random::<usize>() % divisor.get() == 0`. Its direct
thread-local access is unusual for a library function. In our builds it appears
only when the sampler's codegen unit imports code from the binary crate, because
that import marks the unit as position-independent executable code. A probe with
the sampler alone in its unit gave 460 bytes. Adding one function that can report
an allocation failure gave 469 equal bytes. In the node, the sampler's unit
therefore also holds code that imports from the binary. These two probes were
scratch builds and are not part of the packet.

## Placement

[gate.py](gate.py) needs no compiler. It erases the window before it reads peers.

| Operand of the attempt | Prediction |
| --- | --- |
| Clock read, subtraction, prune, map entry | The only registered body with the callee's masked bytes |
| Arc release, unlock, cleanup panic | The same, then its only `.got` slot |
| `Utc::now`, gate | The registered body of that name or packet. Our probe compiles both to other sizes, so their bytes are not used |
| Four floating constants | The one address that every other instruction of that form with that constant reads |
| `or_insert_with` at `0x476fb90` | The only caller of the registered tree insertion at `0x475dfa0` |
| Sampler | The only function with this division sequence |
| Slow lock | Two slow paths take the one second argument. Only this one swaps a one-byte state |
| Two permit drops | See below |

| Operand of the sampler | Prediction |
| --- | --- |
| Thread-local offset | The other callers of the registered first-use path pass the same offset |
| Fork counter | Read by exactly the other callers of the reseed path, and incremented by the registered `fork_handler` |
| Refill, reseed, `Rc` release, first-use path, cleanup panic | The only registered body with the callee's masked bytes, then its slot |
| Access failure | Three equal bodies exist. All other callers of the first-use path call this one |
| Location | All other callers of the first-use path load the same one before that call |

Both bodies call `_Unwind_Resume` through its import stub.

The two permit drops, `0x4783760` and `0x4783880`, have equal bodies. They are the
only such bodies without a caller outside the attempt. The order of our object's
symbols decides which is which. This is the weakest prediction, because nothing
else outside the attempt tells them apart.

## Limits

- `or_insert_with` is 740 bytes in the node and 468 in our build.
- The probe's gate is 346 bytes. The node's 416-byte gate is matched by the
  [evaluation order packet](../RE-012-node115-utc-cadence-order/README.md).
- The slow lock path is located here, not matched.
- The crate and module that hold the sampler are unknown.

## Reproduce

Rust 1.95.0 (59807616e) and cached dependencies. No captured program runs.

```bash
p=research/work-items/RE-012-node115-timed-attempt-placement
for d in work/timed-a work/timed-b; do
  sh research/work-items/RE-012-node115-ip-semaphore-constructor/build.sh "$d"
  python3 -B "$p/rebuild.py" "$d"
done
python3 -B "$p/gate.py"
python3 -B -m unittest discover -s tests -p test_node115_timed_attempt_placement.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Validation](validation.txt) records two clean builds and the offline tests.
- Proof of change: [Records](records.json) hold the relocations and predictions for the [unlinked](unlinked-code.bin) and [linked](linked-code.bin) images.
- Runtime logs: [Offline output](validation.txt). The captured node was only read statically.

No component gate changes. New code is MIT.
