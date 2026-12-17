# RE-001 #11355 / #3929: bounded pending-contract literal revalidation

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`, the supplied
`refs/remotes/coordinator/w11` snapshot. Worker 1; MIT evidence/replay.
Research allocation: RE-001, historically assets, currently `abci` in the copy
registry. No independent concrete owner/type claim.

## Question and novelty

Does the rejected `0x5b683d0` / `0x3d37710` pair really load different literals,
as RE-004-node115-rule-h-retire says, when checked to the argument's actual
extent? The previously uncovered bounded proof here concerns the slice at
`0x93e9b1`, not a new registration or new copy classification.

The baseline already registers `node115-dcopy-5b683d0` and lists two differing
callees. That classification is **unchanged**. This packet adds a directly
replayable correction to the old literal objection, an instruction-derived
extent, and boundary/corruption controls. It does not repeat the elapsed-ABI
work, modify previous evidence, or claim new reconstructed bytes.

Before selecting this question, inspected the retirement pair list, both old
and current comparators, the wave4 source packet, current registry record and
address hits in work-item READMEs. No existing focused literal-extent replay
was found for this pair. No fetch, public access or target execution occurred.

## Observations

All addresses are link-time ELF virtual addresses. The FDEs are
`[0x5b683d0,0x5b684e8)` and `[0x3d37710,0x3d37828)`. Both decode completely.
Their local branch destinations are valid instruction starts at the same body
offsets. There are exactly three external PC-relative destinations:

| Operand field offset | Target destination | Reference destination | Complete comparison |
| --- | --- | --- | --- |
| `+0x21` | `0x93e9b1` | `0x7baa7f` | Same 29-byte slice `token_to_pending_evm_contract` |
| `+0x37` | `0x57cf860` | `0x41c6110` | Complete code extents 1201 and 1270; not exact copies |
| `+0x108` | `0x52786d0` | `0x412a550` | Complete code extents 2304 and 2104; not exact copies |

The LEA at root offset `+0x1e` puts the literal address into `rax`.
`mov edx,0x1d` at `+0x25` supplies its length. The intervening moves preserve
that length and put `rax` in `rsi` before the call at `+0x36`. This establishes
the whole supplied slice, without using a nearest-pointer boundary heuristic.
There are no dynamic/static relocation overlays in either slice or root body.
The data destination is a byte slice, not a pointer table or vtable.

The old checker reads 64 bytes. Its first unequal byte is `+42`, in neighboring
`HardforkHashTracker` versus `ScalarUpdates` text. Its word5 rejection is
reproduced in `focused.log`. The exact 29-byte object is equal. This corrects
the old sentence that this function loads another literal; it does **not**
justify overturning the whole-function rejection.

`observations.json` includes complete callee body hashes and extents, the raw
64-byte comparison inputs, all root destinations and local branches.
`disassembly.txt` retains independent GNU objdump output for both complete roots (trailing whitespace stripped).
No callee equivalence is inferred from truncated code or a recursion cutoff:
both callee pairs already fail the complete-extent prerequisite. Descendant
semantic equivalence is unresolved and unnecessary for this rejection.

## Implementation and comparison

No new Rust function is claimed or rebuilt. Existing MIT wave4 `bodies.bin`
bytes `[849,1129)` are digest checked and compared against the target, masking
only four-byte fields at `+0x21`, `+0x37`, `+0x108`. All remaining bytes agree;
raw compiled-source equality is false. This is a static admissibility audit,
not independent recovery of the root or either callee.

The no-argument replay uses pyelftools for section-bound reads and relocation
inspection, the repository FDE reader, and Capstone for complete instruction
decoding. It rejects incomplete decoding and unresolved indirect root control
flow. Positive controls compare the full slice and normalized complete bodies.
Negative/boundary controls flip each of the 29 literal bytes, mutate the byte
immediately outside the slice, reject invalid read lengths, mutate the first
and final body bytes, and preserve rejection for unequal callee extents.
Saved observations must match a fresh extraction exactly.

## Reproduce and verification

From the repository root, offline with the authenticated artifact materialized:

```sh
python3 research/work-items/RE-001-i11355-w11n1-pending-literal/replay.py
(cd research/work-items/RE-001-i11355-w11n1-pending-literal && sha256sum -c MANIFEST.sha256)
make doctor verify
make reproduce
git diff --check
```

Tools: Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU objdump 2.42.
The focused old-checker invocation is equivalent to importing the existing
`RE-004-node115-rule-h-retire/check.py`, constructing `Cmp()`, then calling
`site('data',0x93e9b1,0x7baa7f,0x5b683d0,0x5b684e8,0x3d37710,2)`.
All actions ran through the supplied execution controller in `/home/user/jobs/1`.
Only this new packet was written. No captured code was run.

Initial `make doctor verify` passed; doctor reports analysis ready, exact
rebuild not ready, Ghidra absent, and rustc 1.94.1 absent (1.95.0 available).
The first development replay rejected an overly inclusive setup-instruction
range that included the call itself; correcting its upper bound made the
instruction-flow assertion pass. The final replay and focused old-comparator
reproduction pass. Final `make verify` passed (10600 packet manifests / 77004 entries), and
`make reproduce` passed. The staged whitespace check caught four objdump
trailing-space lines; those spaces were stripped before final validation.
Manifest verification and the replay also passed from inside the packet.

## Limits and next question

The pair remains **inadmissible as an exact copy**. No registration, numerical
credit, milestone or full-scope gate changes. Equal slice contents do not prove
behavioral equivalence of the different writer callees, concrete type ownership,
whole-ELF identity, runtime reachability or Rust reconstruction correctness.
Next: independently recover the writer at `0x57cf860` and establish its helper
closure before considering a stronger equivalence argument.
