# RE-008 / #3926: identify the QC projector's previously unnamed consumer

- Component: consensus; helper ownership, static proof only; no gate request.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `19f8801cc3b7e7a1003c35c68c6a5b4f43b4651e` (coordinator-provided
  origin/main snapshot). No fetch, target execution, emulation or networking.
- Authored scope: this new directory only. MIT. No source/registry/gate edits.

## Question and new result

The earlier [key-projectors packet](../RE-008-i3926-consensus-ownership-qc-key-projectors/README.md)
found two extra calls to `0x5acc370` in `0x4e2bbb0`, explicitly leaving that
caller's ownership unnamed. Its already-established QC/tracker sharing and
key-copy semantics are not new findings here. The catalogue and empty
seed-candidates record were consulted; seeds supply no boundaries.

This packet closes that specific ownership gap: the extra caller constructs a
**block summary containing a QC summary**, whose projected keys are serialized
as **`signers`**. This attribution follows actual output-pointer transfer,
field-name bytes and call operands, rather than proximity or similar bodies.
The descriptive name is inferred; no original Rust function name is claimed.
This consumer does not call the QC admission collector. Sharing its key
projector therefore cannot establish an admission-checking role.

## Original evidence

All addresses are original ELF VAs, exclusive ends. `observations.json` records
actual FDE/CIE/LSDA coordinates, file offsets, complete-body hashes, direct CFG
edges, and explicitly unresolved indirect jumps. `raw.tsv` contains 180 selected
instructions, original bytes and operands, not whole-function dumps.

The constructor is `0x4e2bbb0..0x4e2c157` (1,447 bytes). Its only direct-E8
caller census is empty. Its sole RELATIVE pointer is slot `0x64eb2f0`, with
symbol index zero and addend `0x4e2bbb0`. A `.text` FF15/FF25 census, confirmed
at instruction boundaries by complete containing-FDE decoding, finds:

| Caller FDE | Slot call |
| --- | --- |
| `0x57e7f20..0x57e82e0` | `0x57e8246` |
| `0x57e82e0..0x57e886c` | `0x57e8325` |
| `0x57e8870..0x57e896d` | `0x57e8887` |

The last caller supplies `rsp+0x68` as the constructor output and then passes
that same pointer as RSI to `0x4ec7a00` at `0x57e8898`. That consumer preserves
RSI for `0x4ec8c00` at `0x4ec7a17`. The latter's seven field writes establish:

| Summary offset | Exact field | Writer |
| --- | --- | --- |
| `+0xe4` | `proposer` | `0x510f4c0` |
| `+0xb0` | `round` | `0x5113050` |
| `+0xa0` | `tx_hashes` | `0x5112e00` |
| `+0xd8` | `time` | `0x51112f0` |
| `+0` | `qc` | `0x5113210` |
| `+0x60` | `tc` | `0x5110a90` |
| `+0xb8` | `hash` | `0x510fef0` |

The `qc` writer calls `0x4ec8580` at `0x51132d6`. Its six field writes bind
`hardfork` to `+0x18`, `round` to `+0x28`, `certified_parent_round` to `+0x30`,
`committed_round` to `+0x38`, `block_hash` to `+0x40`, and **`signers` to `+0`**.
Each literal is read at the length passed in EDX; `qc` and `tc` are adjacent
slices, not one inferred string. Argument offsets and writer destinations are
checked separately from whole-file authentication.

Both constructor projector calls (`0x4e2bde4`, `0x4e2be7f`) write to `rsp+0x80`.
The output transfer at `0x4e2c073..0x4e2c0a2` moves that area to output `+0`,
which the field chain above identifies as the QC summary's signer vector.
Static normal-CFG traversal finds exactly two call sequences:

1. `0x57e8d40`, `0x5acc370`.
2. `0x57e8d40`, `0x5acc370`, `0x5ba6950`, `0x4dbffc0`.

Thus the two projector sites are alternatives, not two projections on a single
normal path. The first path jumps past TC materialization at `0x4e2be0b`.
The second constructs the additional `+0x60` output. Other helper bodies,
including `0x57e8d40`, are outside this study.

The constructor also resolves a previously unnamed scalar: the field serialized
as `round` is a saturating successor. At `0x4e2bbfa..0x4e2bc29`, input `+0x18`
equal to `0x8000000000000001` selects input `+0x50`; otherwise it selects
input `+0xa0`. At `0x4e2c00f..0x4e2c019`, INC followed by CMOVNE selects the
incremented value unless it wrapped to zero, in which case it uses `u64::MAX`.
It stores that result at output `+0xb0`. This is summary materialization;
it does not establish a consensus transition or round admission rule.

## Reproduce and controls

From repository root, no required arguments, no downloads:

```sh
P=research/work-items/RE-008-i3926-consensus-ownership-qc-summary-consumer
python3 -B "$P/replay.py"
python3 -B -O "$P/replay.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7; original exploratory disassembly used GNU objdump
2.42 with `-d -Mintel --start-address=... --stop-address=...`. The replay uses
the existing digest/FDE reader and E8 census from the key-projectors packet;
its SHA-256 is retained. It re-derives snapshots without overwriting them.
`--record` only creates missing snapshots. Checks remain active under `-O`.

Positive controls: eight complete FDE decodes (6,157 bytes of inspected code,
not recovered-code credit), all local direct branch boundaries, three slot
calls, 13 literal/offset/callee bindings, and both normal constructor paths.
Nine negative controls bypass target hashing: each projector displacement,
each of the `qc`/`signers` literal lengths, the TC field offset, a truncated
owner, a shifted RELATIVE destination, inverted round CMOV, and a changed
consumer argument. All reject. Four scalar boundary cases (0, 1, MAX-1, MAX)
check the INC/CMOV algebra, explicitly not target execution or differential tests.

`make doctor verify` and `make reproduce` passed; verbose logs remain in
`work/worker9-doctor-verify.log` and `work/worker9-reproduce.log`. `offline.log`
retains focused replay output. Final full suite/catalogue are coordinator-owned.

## Limits and next step

No Rust function or compiled-byte identity is claimed. The existing collector
candidate remains unmatched. Exploratory collector variants also failed to
match; no speculative implementation is submitted. No denominator or gate changes.

The two dispatch callers contain unresolved indirect jumps; they are fully
decoded but their jump tables are not interpreted here. The slot census covers
FF15/FF25, and E8/RELATIVE searches do not exclude computed pointers or other
relocation types. CFG paths are syntactic normal paths, not feasibility proofs.
LSDA payloads, unwind behavior, allocator failures, nested serializer behavior,
actual JSON bytes, helper bodies and full-node identity remain open.

Next: recover the full block-summary constructor in independent Rust using the
now-bound QC/signers and TC field layout, while leaving admission semantics in
the separate collector. Existing code and prior raw evidence remain untouched.
