# RE-002 · Complete L1VoteStakes StrRead reader

Single target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
`artifacts/node/115/hl-node`. Addresses are ELF VAs and ends are exclusive.

## Binary question

Can the [earlier unequal-length comparison](../RE-008-staking-vote-stakes-json/)
for serde_json StrRead L1VoteStakes be reproduced and then closed
without changing the two-field Rust decoder? Both calls at `0x1f8430b`
and `0x1f849a9` in the 6,241-byte ActionTracker specialization reach
`0x1f9ad20..0x1f9ba38`. FDE `0x10c7e78` records 3,352 bytes.
The original Cargo output is 3,386 bytes. The previous packet
identified four accesses to temporary storage at caller-relative
instruction offsets +0x9ac, +0x9b8, +0xb6e and +0xb7a in L1VoteStakes.

## Blocker and bounded experiment

In the local build, the map result slot becomes live before the
JSON colon check, although the map call runs only when the check
succeeds. The EofWhileParsingObject and ExpectedColon cases call
peek_error and do not consume that slot. In the stock build those
two error temporaries are at rsp+0x68. Both are at rsp+0x30 in the
node. The observed stack frame shrinks from 0x138 to 0x128.

The [buffered profile](../RE-008-staking-buffered-profile/) emits
the full Rust specialization, but its verifier cannot vary that
one lifetime. Toggling LLVM's first-use lifetime heuristic also
kept the 3,386-byte body. An experimental field deserializer and
a transparent wrapper instead produced 3,330 and 3,348 bytes with
different instructions. Neither is used in this comparison.

[lifetime.c](lifetime.c) reads the unchanged profile's post-ThinLTO
bitcode and calls the LLVM backend bundled with Rust 1.95.0 twice.
Both runs use the same x86-64 PIC target, trap policy and separate
function and constant sections. The control reproduces the original
3,386-byte compiler symbol byte for byte. The second run delays one
`llvm.lifetime.start` intrinsic to immediately before the L1Map
return-slot invoke. It changes no executable operation, constant,
stack displacement or branch. The backend selects registers, assigns
stack slots and emits complete object files independently of the node.

The test checks the return-slot argument and its derived pointers
before making this change. The use set has one writer, two address
calculations, two loads, one copy source and two lifetime ends.
Each reachable block and lifetime state is traversed before and after
the move. Every read must follow the writer's normal return within a
live range. LLVM verifies both modules. The experiment relies on
[LLVM's object lifetime semantics](https://llvm.org/docs/LangRef.html#object-lifetime)
and its [stack coloring pass](https://raw.githubusercontent.com/llvm/llvm-project/release/22.x/llvm/lib/CodeGen/StackColoring.cpp).
This is a compiler hypothesis. The original build policy remains unknown.

## Evidence

[rebuild.py](rebuild.py) checks the complete Cargo symbol, the
recompiled control and the candidate, the full caller and both
call sites, and the captured FDE. The supplied [body](bodies.bin)
is the unplaced output of the candidate run. [records.json](records.json)
stores all raw differences, fields and address assignments.

| Check | Result |
|---|---:|
| Full raw symbol | 3,053 / 3,352 bytes |
| Outside compiler relocation fields | 3,036 / 3,036 bytes |
| After empirical placement | 3,352 / 3,352 bytes |
| Equal-length .text FDEs tested | 1 |
| Rejected nonfield one-bit changes | 3,036 |
| Rejected field omissions | 79 |
| Rejected changed placements | 79 |

The 79 four-byte ELF fields each have addend −4. There are 40
PLT32, 23 PC32 and 16 GOTPCRELX entries. The profile's original GOT
references use GOTPCREL. The two LLVM API runs use GOTPCRELX and
leave every instruction prefix unchanged. There are no opcode
relaxations or extra masked bytes. Each compiler role is checked
against the [prior operand census](../RE-008-staking-vote-stakes-json/census.json).
The 33 target addresses are empirical assignments, including verified
GOT pointees and the unwind import. This tests conditional placement
and does not recover a global link order. All 228 LSDA bytes match.
The full CFI program agrees. The CIE comparison excludes its
four-byte personality relocation.

The literal keys are vas and qsf. The field-count descriptor and
Expected table also agree. Three source location records still have
different paths. The overflow point in serde_json/src/read.rs is
line 597 locally and 570 in the node. Both de.rs line numbers agree.
Fourteen of 17 direct object-backed helpers qualify outside their
own fields. The three earlier negatives remain open at `0x1d75420`,
`0x2d6d570` and `0x2474d20`. No separate helper or data credit is
requested. Neither crate version identity nor whole dependency
equivalence follows from this one complete reader.

## Static offline replay

Use the original locked local sources and Rust 1.95.0 with its
bundled LLVM 22.1.2 shared library. Tested using GCC 16.2.1, LLVM C
headers 23.1.5, GNU binutils 2.47 and Python 3.14. Two independent
output directories reproduced the same [log](offline.log) and proof.
The harness never executes the captured node or visor.

```sh
p=research/work-items/RE-002-node115-serde-l1-vote-stakes
(cd "$p" && sha256sum -c MANIFEST.sha256)
for name in l1v-a l1v-b; do
    bash "$p/build.sh" "$name"
    python3 -B "$p/rebuild.py" "work/json5/$name" >"work/json5/$name/check.log"
    cmp "$p/offline.log" "work/json5/$name/check.log"
done
```
