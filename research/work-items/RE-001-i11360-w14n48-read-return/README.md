# RE-001 #11360 / #3929: request frame return cleanup

Component: node runtime / transport. Sole target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `d5b5674f36e497e62eba497860bcba06577a1536` (coordinator w14).
All edits are confined to this new packet; independent Rust and Python are MIT.

This adds a differential comparison of the cleanup decision after frame-read
poll `0x5ab4390` returns to `0x5a6125a`, before request decoding. The earlier
`RE-005-node115-gossip-request-consumer` establishes selected static transfers
and sentinel branches; it neither interprets this slice nor checks its cleanup
call ordering. That mapping is prior evidence, not a new finding here.
The new question is whether suspension preserves the reader owner, and which
completed reader state drops the nested object, releases its buffer and clears
its live flag before forwarding either the error or data arm.
This is distinct from worker 48's prior response-send continuation at `0x5a610d0`.

## Observations and comparison

Coordinates are ELF VAs. `observations.json` binds the enclosing FDE
`0x5a60a50..0x5a61e38`, selected raw instructions, actual file offsets, full
artifact digest, the release relocation and exact interpreter dependencies.
`focused-records.json` retains only the inventory row and prior FDE record used.
The FDE supplies extent evidence, not whole-function semantic closure.
The caller at `0x5a61255` writes its result at stack +0xf0.

The replay starts at the real continuation, stops at the three following
control-flow boundaries, and compares compiled independent Rust against
interpretation of the actual instructions:

- First word `0x8000000000000001`: stop at `0x5a6127c`, write active state 3,
  pass low AL=3 to the enclosing suspension logic, preserve the reader object
  and do not call any selected cleanup helper.
- Other first words: load pointer/length into R15/R12 and save the prior R12/R15
  in stack slots +0x30/+0x28. Saved reader byte at object +0xe98 equal to 3
  calls `0x5a47120(object+0xea0)`.
- Saved byte 5 calls `0x5a462f0(object+0xed8)` first, then invokes release slot
  `0x64df4a0(pointer at +0xeb8, capacity at +0xeb0, flags=0)` only for nonzero
  capacity, then clears byte +0xe99. This ordering holds for both error and
  data continuations. Other tested state bytes make no such calls or clear.
- After cleanup, first word `0x8000000000000000` reaches `0x5a6130f`; other
  words reach `0x5a6143f`. Pointer and length survive the modeled cleanup calls.

The result nomenclature (pending/error/data) is an inference from the surrounding
poll/decoder flow; the numeric values, stores and calls are direct observations.
The full object region is compared against its initial poison pattern plus
only the expected state/live-byte changes. Stack pointer, RBX, selected saved
slots and forwarded registers are checked separately. Volatile registers and
flags are poisoned after modeled calls by the existing interpreter.

`comparisons.tsv` contains every raw comparison: input first word, reader state,
capacity, length, live byte; then exit class (0 pending, 1 error, 2 data), active
byte, live byte, forwarded pointer/length (zero means not forwarded), call log.
Cleanup argument offsets in the log are decimal. All inputs are synthetic.
Tests include zero capacity, zero length, 65535 length, sentinel neighbors and
upper-word values. Out-of-domain capacities and inactive-state combinations
are dispatch probes only, not claims that safe Rust or a real peer creates them.

## Reproduce

From repository root, with Python 3, Capstone and installed Rust 1.95.0:

```sh
p=research/work-items/RE-001-i11360-w14n48-read-return
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

No required arguments, network, Cargo registry or historical Git objects.
The replay authenticates the complete artifact and exact tool hashes, compares
focused evidence and all raw results, builds `candidate.rs` with Rust 1.95.0,
edition 2021, opt-level 2, and removes its temporary build directory. Only that
new independent executable runs; the captured ELF is read as data.
Nine one-byte instruction corruption controls bypass the digest check in
interpreter memory only and must disagree or fail closed: pending branch and
state, both cleanup state comparisons, both error branches, zero-capacity
branch, release flags and live-flag clear. No comparison masks.

Two isolated absolute-path replays copy only this packet, the three pinned
`tools/*.py` inputs and `artifacts/node/115/hl-node` into separate temporary
repository layouts beneath this packet. `isolation.log` retains their output.
The exact command is in `isolation-command.txt`; it does not fetch sources.

## Results and limitations

1,458 comparisons passed, with nine detected corruptions. `make doctor`,
`make verify` and `make reproduce` passed; the final manifest and whitespace
checks passed. Full unsharded tests were not run, per coordinator assignment. `replay.log` and
`comparisons.tsv` retain raw results. These are test counts, not coverage credit.
No complete native Rust function match, compiled-body identity, full async ABI,
wire-codec recovery or acceptance gate is claimed. The candidate is a bounded
semantic model, not a replacement for the native coroutine.

The cleanup helpers are call-log models, not recovered implementations. They
preserve memory and the SysV callee-saved registers while the interpreter
poisons volatile registers. The release slot uses an explicit interpreter hook;
its actual relative relocation is independently pinned but its body is not run.
No claims about helper writes, panics, unwinding, aliasing, valid live object
construction, scheduler behavior, later decoder branches or actual allocation.
No I/O, target execution, signatures, greeting or range-error processing.

Development negatives retained: the first prototype stopped on an unmapped
indirect release at `0x5a61429`; the final harness explicitly maps this slot to
its declared model. A witness-sampling script then exceeded its 1,458-row list;
it was replaced with retention of every raw comparison. Neither failure was a
target mismatch; controls remain enabled.

Next question: close the two reader cleanup helpers' observable memory and
unwind effects, then compose this boundary with the full frame poll and decoder.
