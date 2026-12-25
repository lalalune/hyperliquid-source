# RE-009 #3910 · Checkpoint descriptor identities and two wrapper constructors

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
These 14 ABCI-owned functions are dependencies of the Storage checkpoint
traversal. [The exact previous rows](previous.json) are the output of
[raywave42](../RE-009-i3910-raywave42/README.md). This packet narrows
operands within existing functions. It adds no functions or data windows.

## First comparison

Of 41 previously open operands, 25 had the same terminal methods
`0x141b9b0` and `0x141a020` for all choices. They are outside this study.
[The first forecast](forecast.json) chose all 16 others and matched 14.
The [initial comparison](initial-reveal.log) and the full [comparison
records](comparison.json) preserve both failures. The primary proposal
improves 12 functions by 56 bytes. The other two retain their previous
bytes and masks in this comparison.

| Stage | Functions | Raw equal before | Raw equal after | Bytes | Remaining fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| First trial with misses left open | 14 | 10,085 | 10,141 | 10,169 | 7 |
| Rows offered by the first trial | 12 | 9,705 | 9,761 | 9,781 | 5 |
| Reserve correction after reveal | 1 | 253 | 257 | 257 | 0 |
| Stream correction after reveal, conditional | 1 | 127 | 131 | 131 | 0 |

The final two rows are separate alternatives to keeping each miss open.
Including both gives 10,149 equal bytes, nine exact functions and five
remaining four-byte masks in these 14 functions. Those masks are at
`0x3c4ff00+421`, `0x3c502c0+429`, `0x3c51d00+429`,
`0x3c589e0+421` and `0x3c68540+429`. Offsets here are decimal. Each
proposal uses the exact original ID, owner, bounds and target hash, and
saves the entire previous row as `prior_candidate`. Do not overwrite a
separate placement of one of these five fields when joining proposals.

## Prediction boundary

[Predict.py](predict.py) uses the previous compiler model bank, classified
open offsets and admitted alternatives. It authenticates the ELF then
skips all 58 previous text bodies (45,515 bytes plus alignment), all
their FDEs and the LSDA section. Omission happens before indexing any
exterior code. It rejects 174 attempted reads at and across the omitted
spans. Independent fills of 00 and CC produce identical records. The
historical model choices, source interpretations, parent field order and
candidate lists are conditional inputs. The scope is an operand holdout
given those inputs. Original type researchers may have seen these functions.

The 45 paired inputs of the launchers at `0x2b7f5b0` and `0x54423c0`
identify the parent for each selected Exchange slot via
`[rdi + 0x78 + slot*8]`. Both traversals must resolve to the same
visitor after following direct or indirect tail jumps. A parent may reuse
one descriptor load for several children. The paths in the script count
distinct descriptor loads in instruction order. Source positions in the
table below count fields in the named record.

| Parent and field | Endpoint | Exterior test |
| --- | --- | --- |
| Slot 8 finished deposits key | `0x64773e0` | The deposit-vote map uses EventId. Its distinct leaf sizes are 8, 1 and 32. The other 64-byte record has a different shape. |
| Slot 8 finished withdrawal key | `0x6477340` | Both withdrawal tracker maps use the same UserNonce key, with 20-byte and 8-byte members. |
| Slot 8 deposit stats | `0x6477480` | The first child uses the same optional timestamp as `lfd`. The two counters share the descriptor for the last pruned block. |
| Slots 8, 10 and 41 timestamps | `0x6474358` | Four instructions cover withdrawal time, jail and unjail time, schedule time and `ldb`. The two slot 10 maps share one visitor. The `lsc` and EpochState time methods agree. The other 12-byte choice builds a one-child wrapper around those methods. |
| Slot 10 retired signers | `0x6476e18` | Only one candidate has a 20-byte validator followed by the exact round descriptor of both epoch trackers and their two key maps. |
| Slot 10 staged rewards | `0x6476f58` | `self_delegation_requirement` and slot 53 `mdb` agree on the two-child Wei method. |
| Slot 9 epoch key | `0x64770e8` | The active and current epoch method pair agrees with two validator-set key maps. A plain integer width alone leaves 28 alternatives. |
| Slot 22 Spot key | `0x6474070` | Slot 36 also maps Spot. The key's methods match the spot member of the accumulator. The key role distinguishes three tables with identical method pairs. |
| Slot 53 `gpc.gm` | `0x64df550` and `0x64df530` | Require a single-child enum, eight-byte alignment and the ordinary word methods. The disjoint peer is `0x4718810`. An aligned nonzero type and a four-byte scalar give different call slots. |
| Slot 40 map constructor | `0x3c4d910` | The compiled 20+21 map and owner stride identify `0x3c56090`. Two direct wrappers at `0x39178d0` and `0x4428490` agree, including each held out in turn. Indirect map descriptors alone permit two constructors. |

The first prediction for slot 8 `Reserve::C` used the named MessagePack
word type. For slot 48 it used the neighboring three-child aggregate
because both aggregates end with the same descriptor. These guesses were
wrong. The following two reviews were designed **after** seeing the misses.
[Review.py](review.py) runs both with all 58 subjects omitted again.
[Review.json](review.json) records the 00/CC agreement, competing choices,
program references and compiler controls.

## Reserve review

The first choice of `0x648cb38` describes an ordinary word. The
[existing root projection](../../../src/node115-abci/src/state/state_file_inputs_exchange.rs)
assigns the same quantity operation to `bal` and to `i` and `a`. This
is a pre-existing semantic assumption. The named wire record declares
all three as `u64`, so the wire type cannot establish that assumption.

The disjoint [reserve vote](../RE-011-i3917-bridge-reserve-vote/README.md)
sites at `0x28d0d58`, `0x53902d4` and `0x539b0f4` apply the same bound
to both words, compare them and write them at reserve offsets 8 and 16.
Three withdrawal readers at `0x2c3ef95`, `0x5597c45` and `0x559e505`
use the first word plus the withdrawal amount in a comparison with the
balance at reserve offset `0x1c8`. These comparisons support the shared
quantity interpretation. They do not uniquely recover a Rust type.

The parent visitor `0x44e7090` passes the base itself to the enum.
It passes `+0x1c8` to the only parent word with a word-plus-empty-child
descriptor, `0x648cb10`. Its visitor `0x46f5490` reaches the same
ordinary word writer as the next parent field and a separate zero-sized
writer that never reads the input. The compiler model reuses one
descriptor for both enum payloads. Under the quantity interpretation,
the [revised comparison](reserve-comparison.json) matches 257/257 bytes.

## Stream review

The [earlier stream study](../RE-009-node115-abci-stream-visitor/README.md)
already documented the measured call. The revised calculation consumes
no address from that study. The exterior compiler match for the child is
`0x364d040`. Moving backward over adjacent equal-sized three-field visitors
with the same group helper, then the adjacent three-child constructors,
gives two visitors and two constructors. The constructors have identical
unlinked bodies and identical allocator targets. The neighboring visitor
uses `0x364cf50`, which failed the first forecast.

The revised rule assumes the child uses that local constructor run and
the call preserves the local versus GOT distinction. The historical Rust
object contains a local `.text` symbol and type 4 RELA. Of the two
constructors only `0x364cef0` lacks a GOT binding. Under those assumptions
the [stream comparison](stream-comparison.json) matches 131/131 bytes.
Relaxing the binding rule leaves both indistinguishable by body alone.

* Of 393 complete FDEs matching the independent constructors for one to
  sixteen children, 57 disjoint direct calls or jumps reach 24 constructors
  and ten GOT references reach six others. No target occurs in both
  groups. The remaining 363 lack such references in this scan. These
  numbers count decoded instruction-boundary references in indexed
  exterior functions. They exclude descriptor dispatch.
* The broader scan finds **seven counterexamples** among 6,463 distinct
  GOT-bound functions. The targets are `0x5d1f080`, `0x5d1f410`,
  `0x632b2f0`, `0x63399c0`, `0x63577f0`, `0x63efe40` and `0x63f09f0`.
  Each has a verified direct and GOT call. No whole-image invariant
  follows from the constructor evidence.
* [Probe.rs](probe.rs) uses the independent Rust constructor body from
  [nodes.rs](../RE-002-node115-elf-root-constructors/nodes.rs) with
  `N = 3` in two crates. The [Linux compiler log](boat.log) retains
  complete ET_REL bodies and RELAs. Two fresh Rust 1.95.0 ThinLTO passes
  produced the same log. For an address-taken local function and a global
  function, both exact 81-byte compiler bodies occur, with caller RELA
  types 4 and 9 respectively. Another user of the public function in its
  own crate still uses type 9. Without the local address escaping, the
  local constructor shrinks to 78 bytes. The non-PIC control gives two
  80-byte constructors and two direct calls. The linkage result depends
  on the compiler profile and symbol visibility.

## Replay

The reserve reader correction in [reserventl44](../RE-009-i3910-reserventl44/)
changed the pinned tracker from `47f3899f…` to `9ef064fe…`. The original
input check failed on `state_trackers.rs` alone. [The replay](historical.py)
reverses the pinned edit in a private directory, checks the forward
round trip, and authenticates all 75 inputs before running the original
forecasts. The original input hashes and compiler records are unchanged.

Run from the repository root with Python 3.12, pyelftools 0.33 and
Capstone 5.0.7. The historical comparison is replayed in full after both
plans are fixed. The current registry is never needed. A fresh proposal
directory may be passed to `historical.py`. The first file omits both failed
trials. The two additional files are disjoint one-row proposals.

```bash
p=research/work-items/RE-009-i3910-wavepeer43
bash "$p/replay.sh"
d=$(mktemp -d)
python3 -B "$p/historical.py" --proposals "$d"
bash "$p/replay.sh" "$d"
```

To reproduce the independent compiler controls on Linux x86-64 with
rustc 1.95.0 installed, use a fresh output directory for each pass.

```bash
d=$(mktemp -d)
for pass in first second; do
    nice -n 17 bash "$p/probe.sh" "$d/$pass" > "$d/$pass.log"
    cmp "$p/boat.log" "$d/$pass.log"
done
```

[Offline results](offline.log) cover 72 original LSDA call sites.
Eleven frames agree fully under the repository comparator. Three at
`0x3c4ff00`, `0x3c589e0` and `0x3d37a50` differ by four LLVM
DW_CFA_nop padding bytes. The tests reject mutations of each unmasked
byte, each bit of a placed displacement, each competing destination
(198 primary and 561 plus 84 on review), and changed CIE, CFA and LSDA
contents. Both comparisons use the original signed `S + A − P` or
GOT-slot expression. No captured program was run. Whole-program linking,
nominal types, runtime state equivalence and the Storage gate remain open.
