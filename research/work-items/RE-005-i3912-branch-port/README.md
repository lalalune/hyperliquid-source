# RE-005 · #3912 · Functions of the action-wire branch, placed at their node #115 addresses

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is read as data and never run.

**Question.** The branch `codex/node115-action-wire-3912-1223` (head dfa1ded600) registered 21 functions that main did not have, and had
better bodies for three functions whose candidates on main were unequal. Which of them reproduce against current main, and are
they equal to #115 once their relocation fields are filled?

## Method

1. The packets of the branch were copied unchanged and their check scripts and tests were run here on 2026-12-25 (exceptions under
   Limits). Their bodies are output of rustc 1.95.0 from the independently written Rust source in each packet, before linking: every
   relocation field is zero.
2. [place.py](place.py) reads each compiled body and its ELF relocation list ([specs.json](specs.json) names them), requires one
   complete `.eh_frame` FDE of the same extent and equality of every byte outside the fields, then fills the fields.
   **The four bytes of each field are the displacement read from #115**, under the owner's 2026-12-17 decision. Nothing else comes from
   the target, except the eight initial-exec TLS fields, whose three opcode bytes take the psABI local-exec form.
3. Every filled field is audited. It must be the displacement of one decoded instruction, of the form its ELF type needs.
   Its destination must be a function start, a `.got` slot with a dynamic relocation, a PLT entry of an import, or allocated data.
   No reference that leaves the function may lack a relocation.
4. [data.py](data.py) builds the data objects these functions read and that no data window held on 2026-12-25: seven jump tables
   (compiled label + function address - table address) and eight constants from the compiled objects.
5. [register.py](register.py) writes the registry rows. The placed body of a function that already had a row goes on top; the
   unplaced body and the older unequal candidate stay under `prior_candidate`.

## Result

23 functions, 58,217 bytes, all equal to #115 after placement. Before placement the 53,709 bytes outside the 1,121 fields and their TLS opcodes were
equal. The fields lead to 453 functions, 366 GOT slots, 32 import entries, 262 data addresses and 8 thread-local offsets.
[records.json](records.json) lists each field with its destination; [placed.bin](placed.bin) holds the bodies.

| Function | Bytes | Component | Source packet |
| --- | ---: | --- | --- |
| 0x18138b0 | 1,113 | action-wire | [RE-005-i3912-run1-buffered-readers](../RE-005-i3912-run1-buffered-readers) |
| 0x2aa9de0 | 508 | foundation (rust-core) | [RE-005-i3912-helper-startup-gate](../RE-005-i3912-helper-startup-gate) |
| 0x2c92630 | 508 | foundation (rust-core) | [RE-005-i3912-helper-startup-gate](../RE-005-i3912-helper-startup-gate) |
| 0x36c3180 | 8,648 | action-wire | [RE-010-i3912-payload-link](../RE-010-i3912-payload-link) |
| 0x36c5720 | 851 | action-wire | [RE-005-i3912-envelope-neighbors](../RE-005-i3912-envelope-neighbors) |
| 0x3d37e80 | 1,709 | action-wire | [RE-005-i3912-multi-array](../RE-005-i3912-multi-array) |
| 0x44b7020 | 1,720 | action-dispatch | [RE-005-i3912-asset-neighbors](../RE-005-i3912-asset-neighbors) |
| 0x44bd910 | 1,926 | action-wire | [RE-005-i3912-outcome-json-visit](../RE-005-i3912-outcome-json-visit) |
| 0x46b9320 | 6,937 | action-wire | [RE-005-i3912-vote-direct-json](../RE-005-i3912-vote-direct-json) |
| 0x46d1dd0 | 5,480 | action-wire | [RE-005-i3912-validator-vote-json-siblings](../RE-005-i3912-validator-vote-json-siblings) |
| 0x47eafa0 | 1,407 | action-wire | [RE-005-i3912-run1-buffered-readers](../RE-005-i3912-run1-buffered-readers) |
| 0x4d90ee0 | 1,751 | action-wire | [RE-010-i3912-precheck-bodies](../RE-010-i3912-precheck-bodies) |
| 0x4d915c0 | 1,751 | action-wire | [RE-010-i3912-precheck-bodies](../RE-010-i3912-precheck-bodies) |
| 0x4ed87c0 | 1,413 | foundation | [RE-005-i3912-4ed](../RE-005-i3912-4ed) |
| 0x4ee08d0 | 988 | foundation | [RE-005-i3912-4ed](../RE-005-i3912-4ed) |
| 0x4ee1950 | 1,186 | foundation | [RE-005-i3912-4ed](../RE-005-i3912-4ed) |
| 0x4ee2410 | 1,127 | foundation | [RE-005-i3912-4ed](../RE-005-i3912-4ed) |
| 0x4fdbd10 | 1,290 | action-wire (rust-core) | [RE-010-i3912-voteexec-clones](../RE-010-i3912-voteexec-clones) |
| 0x5201f30 | 6,304 | action-wire | [RE-005-i3912-hip3-local-clone](../RE-005-i3912-hip3-local-clone) |
| 0x561b850 | 481 | action-wire (rust-core) | [RE-010-i3912-voteexec-queue](../RE-010-i3912-voteexec-queue) |
| 0x5921480 | 2,450 | abci | [RE-005-i3912-592-neighbors](../RE-005-i3912-592-neighbors) |
| 0x5921e20 | 2,450 | abci | [RE-005-i3912-592-neighbors](../RE-005-i3912-592-neighbors) |
| 0x5b58140 | 6,219 | action-wire | [RE-005-i3912-clone-wire](../RE-005-i3912-clone-wire) |

The 15 data objects hold 1,648 bytes ([data.json](data.json), [data.bin](data.bin)). The ported packets also compare the CIE, the CFA
program and the exception table of 21 of the 23 functions with the compiled object.

## Not placed

0x46d4190, the tagged pretty JSON writer of the trailing stop action, is not part of this packet. The body in
[RE-005-i3912-trailing-json](../RE-005-i3912-trailing-json) equals #115 outside its fields only after separate LLVM `opt` and `llc` passes
over the rustc bitcode; rustc alone gives 2,687 bytes for that source, and #115 has 2,667. Another model gives the 2,667 bytes with
ordinary rustc and no extra pass: [RE-005-i3912-trailing-stop-plain-rustc](../RE-005-i3912-trailing-stop-plain-rustc), which holds the
registered body.

## Functions that need an unusual rustc flag

The label and `source_kind` of these rows name the flag. #115 may have reached the same code without it.

| Functions | Flag |
| --- | --- |
| 0x5921480, 0x5921e20 | `-Cllvm-args=-inline-threshold=100` |
| 0x4d90ee0, 0x4d915c0 | `-Cllvm-args=--inlinehint-threshold=350` |
| 0x2aa9de0, 0x2c92630 | `-Cllvm-args=-inline-cold-callsite-threshold=75` |
| 0x44bd910 | `-Cllvm-args=-capture-tracking-max-uses-to-explore=512` |

## Limits

- The displacements are read from #115, so this shows equal code with audited operands, not an independent link. The ported packets
  tie the destinations to the compiled symbols by role, body or literal; where a helper differs from the one of the same build,
  their README says so.
- The unwind records of the two cache drops 0x2aa9de0 and 0x2c92630 were not compared with a compiled object.
- The compiler was not run again for this packet: the bodies are the ones the branch committed, and each packet's offline.log records
  their builds on a Linux x86-64 host. The checks that need no compiler were run again here.
- Several bodies come from models with opaque callees and layout stand-ins (for example the ABCI prechecks and the cache drops). Names
  of types and fields are inferred.
- One callee has no registered window: 0x4e11020 (11,018 bytes), called by the byte-sequence visitor 0x47eafa0.
- `hip3-local-clone/check.py` and the tests of that packet and of `multi-array` were changed to look for their row in the
  `prior_candidate` chain. The other files are as on the branch.
- `voteexec-queue` and `voteexec-dispatch` need GNU objdump (`gobjdump` on macOS); LLVM objdump prints instructions they cannot parse.

## Reproduce

```sh
p=research/work-items/RE-005-i3912-branch-port
python3 -B $p/place.py --check
python3 -B $p/data.py --check
python3 -B $p/register.py --check
python3 -B -m unittest tests.test_action_wire_branch_port_115
```

Python 3.12 and Capstone 5. [offline.log](offline.log) holds the output of the first two commands.
