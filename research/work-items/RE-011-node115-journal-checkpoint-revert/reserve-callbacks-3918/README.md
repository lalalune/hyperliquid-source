# RE-011 #3918 · Disambiguate transient rehash callbacks

HyperEVM (evm), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a9d328a50422d85f94d5842b565e4dc2861c0a6d`. Static ELF VAs, exclusive ends.

## Reproduce

From repository root, use the two saved offline release builds described
in [insert](../transient-insert-3918/README.md) with the same parent harness,
Cargo.lock and -Csave-temps. Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e). No executable under comparison runs.

```bash
q=research/work-items/RE-011-node115-journal-checkpoint-revert/reserve-callbacks-3918
python3 -B "$q/callbacks.py" work/i3918build work/i3918b > work/cb3918.json
diff -u "$q/results.json" work/cb3918.json
```

## Evidence and comparison

The prior insert proof ends at two reserves. Recheck it before resolving
the reserve +141 LEA into RDX, the call to rehash_in_place and the +635
array hash field on the separate growth path. The shared function saves
RDX at [rsp+8] at 0x5be0cbe and calls through that slot at 0x5be0db9.
Both callback bodies compute ctrl - 64*(index+1) for the bucket address.
Follow each +64 call to the same compiler symbol and target as its own
reserve's +635 field. Each callback uses seed slot 0x64dfa78 at +41.

| Reserve | Callback FDE | Array hash FDE | Raw matches |
|---|---|---|---:|
| address 0x5be16e0 | 0x5be1b20..0x5be1b9c | 0x5be2e00..0x5be2eab | 119/124 + 171/171 |
| storage 0x5be12a0 | 0x5be1ba0..0x5be1c1c | 0x5be2d40..0x5be2dfc | 119/124 + 188/188 |

The shared FDE 0x5be0cb0..0x5be0fd7 matches 789/807 raw.
[Object bytes, target bytes and linked results](results.json) agree across
both builds. All five symbol lengths match the target FDEs. 1386/1414 raw,
1374/1374 outside ten four-byte compiler relocations. Applying S+A-P
at observed addresses restores 607/607 callback and hash bytes.

## Counterexamples and limits

Crossing the callback objects still passes ordinary masking. In separate
target copies change the address LEA displacement to 2f040000 and the
storage one to ef070000. Both mutated reserves also pass masking, yet
each indirect path now disagrees with its direct hash. The endpoint check
rejects both. 1374 literal flips, ten omissions and 160 shifts fail.

All five windows are already catalogued. Record the paired paths without
new bytes or a gate change. Shared rehash operands, reserve cleanup and
allocator paths remain partially bound. No independent layout, runtime,
unwind or whole-ELF claim. Next compare the distinct outer drop callback
and shared allocation cleanup against the two reserve unwind paths.
