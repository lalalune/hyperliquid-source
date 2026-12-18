# RE-009 #3910 · Where the checkpoint copies diverge

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on 673fc4ffc7 and the [Rayon comparison](../RE-009-i3910-checkpoint-rayon/README.md)
landed as 7d07723d52. Does the compiler reproduce the counters and
wrapping lane sum when the checkpoint consumers call separate element
encoders and an out-of-line expansion?

## Evidence

ELF VAs, ends exclusive. [rows.json](rows.json) includes both scan xrefs,
the path through the dispatcher and worker, the encoder and XOF calls,
source symbol and full unplaced bytes, target hash, FDEs, exception table
bytes, relocation fields and instruction traces. Copy pairs give the
destination followed by the source, as offsets from the adjusted stack
pointer or the current vector item. Call sites and arithmetic intervals
in each trace are relative to the corresponding body start.

| Table | Consumer | Object / target bytes | Exact arithmetic interval | Fold |
|---|---|---:|---|---|
| Es | 0x43d7470 | 672 / 688 | 0x43d75b7..0x43d766b | 0x3d4c090 |
| Ea | 0x43d79b0 | 640 / 656 | 0x43d7ada..0x43d7b8b | 0x3d4be10 |
| Ec | 0x43d7720 | 640 / 656 | 0x43d784c..0x43d78fb | 0x3d4bb90 |

Each interval runs from the first counter load through the conditional
back edge of the vector loop. The 180, 177 and 175 bytes agree without
masks, including alignment NOPs. The counters at +0x800 and +0x808
use carry to select all ones. The loop swaps bytes per word, adds
eight 16-bit lanes with paddw, swaps back and advances by eight to
0x400. The input copies at +0x50 and +0x860 and the running value at
+0x1070 agree. The expanded input is at +0x2090 on target versus
+0x1880 in Rust. The next result is at +0x28a8 versus +0x2098.
The 0x810 frame difference (0x30b8 vs 0x28a8) adds a stack probe.
The key loads also use different registers.

All three final folds give 569 vs 639 bytes. At 0x3d4c1b0 and 0x3d4c1d1
the slot fold copies the same current item to +0x1848 and +0x828.
The first supplies the lanes and the second the counters. Between them
0x3d4c1be copies the running value from +0x2058 to +0x18. At
0x3d4c286 it copies the result back. The other folds have the same
offsets. The rebuild keeps one incoming copy at +0x858 and uses it for
both operations. This localizes a separate discrepancy from register
allocation. The arithmetic bytes in the final folds differ.

## Implementation and comparison

[batch.rs](batch.rs) separates a copied key from a borrowed value
and calls a non-inlined encoder and expansion. The original 24-unit
probe produced consumers of 859, 837 and 314 bytes. This experiment
uses 16 codegen units, ThinLTO import limit 400 and inline threshold
350. These are probe settings. The actual compilation profile is unknown.
The account layout and simplified handle for original code bytes follow
the [row observations](../RE-009-node115-checkpoint-hash-batches/README.md).
The helper bodies and allocation strategies are outside this comparison.

[check_rows.py](check_rows.py) uses full STT_FUNC extents and checks
FDE lengths, branch destinations, direct endpoints, GOT bindings,
compiler RELA order and copy operands along the nonempty loop.
It drops the variable .llvm suffix from local symbol labels.
The only byte equality claim concerns the three internal arithmetic
intervals. No aligned score for unequal extents, no registration and
no gate change. The six exception tables differ. The decoded consumer cleanup
regions cover precisely the encoder and expansion calls. Each region
is 35 bytes, with the start and landing pad 16 bytes later on target.
Each final fold protects the ParallelExtend call, over 18 bytes on
target versus 15 in Rust. All six landing pads save rax in rbx. The
recorded target spans use the object section lengths, checking the
encoded call-site table length and zero padding. CIE and whole unwind
equivalence remain open. No vtables were inferred.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), GNU ar 2.42,
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Use the locked
node115-db/checkpoint-hash dependencies offline, including Rayon
1.10.0 and rayon-core 1.12.1. Only the independent tests execute.

```sh
set -eu
p=research/work-items/RE-009-i3910-checkpoint-rows
for i in a b; do
    bash "$p/build.sh" work/cons24$i >work/cons24$i.log 2>&1
    python3 -B "$p/check_rows.py" work/cons24$i >work/rows24$i.log
    cmp "$p/offline.log" work/rows24$i.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial recording used --write. Both builds reproduced [offline.log](offline.log).
Six Rust tests per build checked asymmetric inputs, zero, one, two and
seven rows, exact maximum, overflow and lane wrap. The vendored Rayon
core emitted static mutable reference warnings. Each body rejects a
changed memcpy length. Each matching interval rejects a one-byte shift,
truncation and a low-bit flip at every byte position. No captured program
ran. Next isolate whether passing the merge operation through a separate
iterator adapter can retain both incoming copies in the final folds.
