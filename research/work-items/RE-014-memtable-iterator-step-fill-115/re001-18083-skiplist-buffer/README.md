# RE-001 #18083 — Which inner methods supply StepFill's default buffer?

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d750a951f48e4dd1e5b383ccc39020166693b63e. Static follow-up to
re001-18083-buffer-dispatch and RE-001-skiplist-rep-factory-115.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7
(x86-64 Intel), GNU readelf 2.42 (-WS -Wr -wf), run offline.

```sh
d=research/work-items/RE-014-memtable-iterator-step-fill-115/re001-18083-skiplist-buffer
python3 -B "$d/resolve.py" | diff -u "$d/resolve.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

resolve.log records raw instruction bytes in ELF VA coordinates for 7/7
complete FDE ranges and 16/16 relevant RELATIVE relocations. Assume the
owner's +0xa50 product has address point 0x64d26e8 as in the factory
packet. At 0x5f098b6..0x5f098d6 the outer constructor installs 0x64cc648.
This selects StepFill (+0x40) and the default provider (+0x50). The latter
is a different location from the object's +0x50 inner pointer.

The branch at 0x5f09937 takes the +0x90 path for a zero owner+0xc58.
Otherwise either nonzero options byte (+0x30 or +0x31) also selects it.
With both clear the +0x98 slot equals the 0x64ed778 comparison value
0x5f04d80 for this product, so 0x5f09995 returns to the same +0x90
call at 0x5f0994d. A different +0x98 may instead call rdx. The result
goes to outer+0x50 at 0x5f09953. In 0x6063070 both allocation choices
join the corresponding vptr installation. The constructor passes the
allocator already used at 0x5f098a4. Assume normal successful allocation.

## Implementation and comparison

Previously the 0x5f08851 target was unknown. For the two observed RTTI
names the three slots called at 0x5f087f5, 0x5f087ff and 0x5f08851 resolve
as follows. Names for slot roles are inferred from use.

| Rep+0x50 | Iterator address point | Advance | Valid | Buffer | Current field |
|---|---|---|---|---|---|
| zero | 0x64d2618 | 0x6063060 | 0x6062fd0 | 0x6062fe0 | +0x10 |
| nonzero | 0x64d2680 | 0x6063df0 | 0x6062ff0 | 0x6063000 | +0x38 |

Each valid method tests the same qword its buffer method loads. Both buffer
methods add eight unconditionally. On the issue path (zero width, known
predicate, zero status, stable receiver) a null current field skips the
buffer call at 0x5f0882d. A nonnull field supplies the prefix byte at
current+8 to 0x5f0885e. Thus the event represents a real indirect call
even though neither concrete buffer getter itself parses a length.

## Results and limitations

Both pairs resolved. Four in-memory relocation substitutions rejected,
including swapping in the other valid buffer implementation. The replay
checks selected operands and prints all instructions for manual branch
review. No runtime type frequency, other products, Rust comparison, masks,
registration or full gate claimed. Next trace the advance stores to the
two current fields before validity is tested.

## Does the callback see the old node or its successor?

Base bb304047304d403dcf220399d2e254f2567fc998. Same input and toolchain.
Replay both scripts, since resolve.py checks the validity and getter bodies
used as contracts by advance.py.

```sh
python3 -B "$d/advance.py" | diff -u "$d/advance.log" -
```

advance.log adds complete FDEs [0x6063060,0x6063070) and
[0x6063df0,0x60643c0) to the comparison. The former loads current from
+0x10, dereferences its first qword and stores the result back. In the
latter, 0x6064230 optionally copies [+0x30,+0x40) into [+0x40,+0x50).
The path skipping this copy and the path through it both reach 0x6064239.
That block performs the same three operations on +0x38. In particular
the backup pointer at +0x48 is not the buffer source. Calls via +0xb0
at 0x6063e2f and 0x6063e4d are internal to advance.

The graph includes both outcomes of every conditional jump, direct jumps
and ordinary call fallthrough. It stops at ret or the final guard failure
call. From each entry 5/5 and 313/329 decoded instructions respectively
are reachable by these rules. Removing any one of the three update
instructions disconnects the sole normal return in both graphs. Neither
store can loop back to the update. Two synthetic edges bypassing stores
were rejected. Assume ABI-preserved rbx, a valid current node at entry,
and no external mutation during the calls. No exception path claim.

At 0x5f08806 the validity byte is saved, then tested at 0x5f08829 on
the issue path. With zero width, known predicate, clean status and default
provider supplied as branch conditions, the replay derives the zero test
from the successor and walks to false return preparation or prefix load.
4/4 slot sequences agree. A zero successor stops after two calls.
A nonzero successor adds the getter exactly once and the prefix address
is successor+8. The synthetic value 0x2000 represents nonnull only.
No captured execution or full model equivalence. Next check whether the
same concrete getter is reused after the nonzero-width reader returns
without a change of iterator, subject to the reader side effects.
