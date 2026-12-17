# RE-015 #3921 | node #115 info-api by-name response

Linux x86-64 ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and catalogue reviewed at `9bb25687dd3dbc774a2d3ac010f348e82793d54c`.
Worker nested-info-api-006. Only this packet changes.

## Question and scope

What crosses the two opaque calls in `InfoState::context_by_name`?
The dependency-free `src/info-api/identity/model/Cargo.toml` supplies a model
to `identity/handlers`. Its four h_297b760 variants and black-box main are
comparison probes. The model's name length and repeated XOR word are
placeholders. The mapped inventory lists 0x297b760 as a state reader.
The supplied 16 FDE starts exist in the index, but the specific handler
comes from the probe and the paired GOT xrefs. No inferred seeds exist.
The catalogue already assigns 0x446af70 to dex-registry. No duplicate
membership requested. Candidate for further info-api comparison is
0x297b760 (341 bytes), with 0x2f18a60 (416 bytes) as a collaborator of
undetermined ownership. Neither start had a covering catalogue window.

## Observations

* At 0x297b77b unsigned length below 101 takes the lookup branch.
  The long input path writes tag 0x158 and length at +0x18.
  0x297b7b3 passes stack output, state+0x1330, name pointer and length.
  The relative relocation at 0x64e6a68 leads to 0x446af70.
* For nonempty names the resolver advances by 0x510 from [registry+8].
  The comparison of zero against [row+0x378] skips on signed overflow.
  It follows [row+0x4a0], compares length at +16 and calls bcmp on
  equal lengths using the pointer at +8. A zero result leads to
  [out+8] = row and tag 0x1a2. Exhaustion selects 0x156.
* The handler branches away on any tag other than 0x1a2. At 0x297b7d6
  RSI holds that row pointer and RDX holds state+0x90. The relative
  relocation at 0x64e5090 leads to 0x2f18a60. This corrects the model's
  index interpretation for this path.
* 0x2f18aab calls 0x2ee5820 with output at stack+8 and an input
  spanning [row+8] through that pointer plus 32 times [row+16], exclusive.
  At 0x2f18aba the ordinary branch excludes [row+0x30] = 1<<63.
  For tag 2 the two address pairs use 72-byte strides from [row+0x38].
  0x2f18b7d calls 0x2eed5f0 with output at stack+0x90.
* 0x2f18b82 loads [row+0x58] into R15. The third call receives
  state+0xd8 and this word. Its target 0x3c07600 reads at argument
  one +0x1b8. The caller overwrites RAX and retains R15 across the call.
  The return copies at 0x2f18b96 and 0x297b7dc yield the following
  offsets relative to the final tagged handler output.

| Handler bytes inclusive | Source in 0x2f18a60 |
| --- | --- |
| +8..+0x1f | stack +8..+0x1f |
| +0x20..+0x3f | stack +0x90..+0xaf |
| +0x40..+0x47 | row +0x58..+0x5f |

## Inferences and limits

The arithmetic fits a circular sequence with capacity, base, head and
length at row offsets 0x30 through 0x48. The safe Rust projection assumes
head and length at most capacity and representable addresses. It tests
empty, head equal to capacity, exact end and wrap. Rejections are local
guardrails. The reply test compares origin tokens against the decoded
moves under SysV callee-save rules. The two stack regions are inferred
producer results. No assertion about initialization, padding, ownership,
wire types or lookup side effects follows from these transfers.
Empty-name resolution, the sentinel representation, helper internals,
unwind paths and production dispatch remain open. Next trace the writes
of 0x2eed5f0 to distinguish meaningful fields from padding.

## Offline replay

From repository root with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7
and rustc 1.95.0 (59807616e), run

```sh
make doctor
make verify
p=research/work-items/RE-015-node115-nested-info-api-006-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier parses actual .eh_frame records, decodes x86-64 Intel syntax,
walks reachable normal branches with call fallthrough and checks selected
instruction sequences, relocations and copy operands. Counts include
syntactic fallthrough after calls that might diverge. It alters one
displacement in memory after authentication and reruns the copy analysis.
See offline.txt for the original output including rejection. It builds only
the independent MIT packet adapter with rustc +1.95.0 --edition=2021 --test.
Before this packet the probe supplied no producer mapping. Two offline
tests now exercise the projection. No captured execution, byte comparison,
normalization, production change, new coverage or acceptance gate.
