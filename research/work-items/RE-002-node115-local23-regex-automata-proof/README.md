# RE-002 #3929 · What owns the regex-automata State drop match?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository and source baseline `ab5ab1cd752a69267468105365b65860bedcd530`.
All addresses are ELF virtual addresses before load bias. Ends are exclusive.

**Exclude the two cleanup calls at 0x15135a2 and 0x151366f as evidence for
regex-automata.** They destroy vectors of shared queue handles. The producer,
unwind paths and last-reference destructor agree with the ordinary and broadcast
stealers in a Rayon registry. These source names are inferences.

## Why the byte match survives

The independent manifest `src/node115-db/vendor/regex-automata-0.4.19/Cargo.toml`
identifies a licensed local input. Its `src/util/determinize/state.rs` lines
109 and 288 wrap a shared byte slice and construct it from the representation.
Separately, the [Wave 20 comparison](../RE-002-node115-hashbrown-wave20-teardown-link/linked-comparison.json)
uses a regex_automata object for the rust-core window
`node115-w20-unattributed-a-1529ed0`. Its offset 49 GOT relocation was selected
by whole-body trial. The object name does not establish the local vendor version
or the original node dependency.

I compared the archived linked section at file offset 7365 with the complete
0x1529ed0..0x1529fc0 FDE. Both hashes validate and 240/240 bytes agree without
masks. The loop steps 16 bytes, decrements the pointed-to strong count and
passes the element address to RBP on zero. Both a slice handle and a queue
handle fit that loop. The load at 0x1529efe resolves via R_X86_64_RELATIVE
at 0x64e0bf0 to 0x5bc29c0. The latter reads the allocation's +0x80 buffer,
compares +0x100 and +0x108, scales capacity by 16 and releases the buffer
storage and 16-byte descriptor on the nonempty-capacity path. On final weak
release it passes size 384 and flags 7 to the shared deallocation slot.

The prior compiler candidate at slot 0x64dfce0 instead resolves to 0x14670a0.
It reads the element's second word and computes (length + 23) rounded down
to eight bytes, consistent with a 16-byte header and byte slice. Only for
checking its recorded unplaced compiler hash, the verifier zeros the four
displacement bytes at [37,41) of this 42-byte helper. Replacing just the
archived GOT operand with this candidate gives **238/240**, differences at
49 and 50. This isolates one field and keeps the other placements fixed.
The verifier rejects that binding even without a whole-file digest check.

## Independent consumer evidence

The [constructor study](../RE-002-node115-dep-vendored-crates-crossbeam-deque-proof/README.md)
identified the FIFO and LIFO pair. Here the new link is from both output
vectors through the 0x15125f0 frame's LSDA at 0x1768ec to the same destructor.

| Protected call interval | Action-zero landing | Header passed to 0x1529ed0 |
|---|---|---|
| [0x15126e7,0x15126f9) | 0x151358a | After partial-result cleanup, RSP+0x180 at 0x15135a2 |
| [0x15127a5,0x15127ba) | 0x1513580 | Jump to 0x1513667, RSP+0x1a0 at 0x151366f |

The first header comes from the second vector of 0x156ba40's output at
RSP+0x298. The second comes from 0x153e850's in-place result at the same
temporary address via RSP+0x1e8. Each producer increments the worker's shared
count and stores a pointer at element +0 and a **single flavor byte** at +8
with stride 16. The constructors store 0 or 1 at worker +24 and build the
384-byte allocation consumed above. A one-bit change at LSDA byte 15 alters
the first landing and fails the independent cleanup check.

The interpretation uses `src/net-utils/vendor/` references
`rayon-core-1.12.1/src/registry.rs` lines 239–260 and
`crossbeam-deque-0.8.8/src/deque.rs` lines 132–170, 300–305 and 589–596.
It assumes ordinary Rust Arc semantics and the observed x86-64 layout.
No version, complete registry identity, other caller, build equivalence or
absence of regex-automata elsewhere follows. A positive dependency claim
still needs an independent automaton consumer. No coverage or gate changes.

## Replay

Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7 in x86-64 Intel mode.
Static reads only. The [log](offline.log) includes source hashes, FDE ranges,
instruction bytes, relocation destinations and both controls. No new build.
From the repository root run

```sh
p=research/work-items/RE-002-node115-local23-regex-automata-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
