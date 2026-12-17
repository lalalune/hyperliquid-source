# RE-015: the startup join compares a chain byte decoded by the joined thread's own decoder copy `0x478c610`, not by `0x332c430`

`RE-015-node115-locus-chain-field-and-gate` traced the live `chn` decode to `0x2f35c20` inside the
Locus decoder `0x332c430`. It left one question open: which callers of `0x332c430` feed the state
that the join helper `0x56467d0` builds and compares at `0x5646ba8` (`cmp byte ptr [rax + 0xb9a]`
against the expected byte). The answer is **none**. `0x332c430` runs only below the state.rs file
reader `0x422e410`. The joined thread decodes the peer's state with a separate monomorphized family.
In that family the chain byte comes from `0x478c610`. The verifier follows that byte statically into
the box the thread returns, and emulation shows that `0x478c610` gives the same results as
`0x2f35c20` on the whole prior corpus.

- Component ID: `constants` (Global configuration, #3909); task `RE-015`. Continues
  `RE-015-node115-locus-chain-field-and-gate` and reuses the corpus and harness of
  `RE-015-node115-chain-decode-emulation` (pinned by SHA-256 in `verify.py`). Related packets:
  `RE-012-node115-startup-join-input-sources` (the thread and closure `0x4d99190`, and the expected
  byte F+0x959 as the local chain), `RE-012-node115-startup-join-selection-exits` (the builder input
  `[packet+0x18]` and the `0x5646ba8` compare), `RE-016-state-materialize-3c2e860-115`,
  `RE-008-locus-msc-fields-115` (`chn` is Locus field 5 at +0xb9a), `RE-009-abci-state-read-115` and
  `RE-001-node115-decoder-type-names` (names of the decoder copies).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
  `tools/x86_115.py` checks this digest before reading any byte.
- Source commit / reference commit: repository `main` at packet time (see `MANIFEST.sha256`). No
  inferred reference source was read or copied, and no #94 material is used. The binary is never
  executed.
- Claim status: **observation**: instruction rows, call census, the result of each dataflow check
  and the emulated vectors. **inference**: the serde/rmp roles (map arm, seq arm, missing-field
  check, Err head) and the no-return assumption below. **unknown**: see the end.

## Reproduce

    python3 research/work-items/RE-015-node115-join-chain-decode/verify.py           # PASS lines, exit 0
    python3 research/work-items/RE-015-node115-join-chain-decode/verify.py --write   # regenerate records.json, vectors.tsv
    (cd src/node115-chain-name-codec && cargo +1.95.0 test --offline --locked --test msgpack_chain_vectors)

A run takes about 45 s. It needs `capstone` and `numpy`.

## Method

- **Census.** The verifier scans `.text` for E8/E9 transfers, REX.W `8D` RIP-relative `lea`,
  `FF 15`/`FF 25` calls or jumps through a slot, and REX.W `8B` RIP-relative loads. It keeps only
  hits that decode as instructions inside an FDE, then adds RELATIVE relocations.
  **Closure.** The transitive direct and RELATIVE-slot callees of `0x4d99190`. Register-indirect
  calls are not followed.
- **CFG** per FDE: direct branches, and `lea`/`movsxd`/`add`/`jmp` rel32 jump tables. Every
  analysed function has no unresolved indirect jump.
- **Constants**: bounded may-sets per register, 8-byte frame slot and byte slot (frame offsets,
  immediates, GOT/RELATIVE slots, allocations, entry arguments).
- **Must-taint, split by path.** The tainted byte starts at a decoder call's result offset. Each
  instruction keeps at most 48 distinct path states; beyond that they are met by intersection.
  Each state holds tainted frame bytes, tainted register bytes, frame blocks whose head dword is the
  Err tag 2, and path constants. A `je`/`jne` edge is dropped when the preceding `cmp` (its only
  predecessor) is decided by those constants.
- **Callee effects.** `memcpy` (GOT `0x64df508`) moves taint only when its destination, source and
  size are single-valued. Any other call may overwrite 0x27a8 bytes from every frame pointer in an
  argument register.
- **Two byte-checked summaries.** Every return of `0x4892290` passes `mov byte ptr [rbx], 6` with
  `rbx` = entry `rdi`. Every return of `0x4814850`, `0x545c870`, `0x5454f40`, `0x5457630` and
  `0x5456120` passes `mov qword ptr [rbx], 2`.
- **Sink classification.** At each output copy, every path state is classified as `chn` (the byte
  lands at +0xb9a), `err` (the copied block has an Err head) or `lost`. A check passes only when
  `chn` occurs and `lost` never does.

## Observations

1. **`0x332c430` belongs to the file reader.** Its only callers are `0x2fd78dc` in `0x2fd7260` and
   `0x32cb193` in `0x32caf70`. Above them: `0x2fd7260` ← `0x32cb0dc`; `0x32caf70` ← `0x3266b02`,
   `0x3266e6b` (in `0x3266520`); `0x3266520` ← `0x422e6aa`; `0x422e410` ← `0x2ae4f0b`, `0x2cdf007`,
   `0x3c13536`, `0x564a68c`. `0x2f35c20` is called only from `0x332d195` and `0x332f373` in `0x332c430`.
   - **The join's compare reads the builder's return value.** In `0x56467d0`,
     `cmp byte ptr [rax + 0xb9a], r15b` at `0x5646ba8` directly follows the builder call
     `0x5646ba2` through slot `0x64e73a0` (→ `0x3c13610`).
   - **Builder slot callers.** `0x64e73a0` is also called from `0x2add95b` (in `0x2adce40`),
     `0x2cc19ea` (in `0x2cc1120`) and `0x3c135c2` (in `0x3c13520`). `0x3c13520` calls `0x422e410`
     first, at `0x3c13536`.
   - **The file-reader slot stays outside `0x56467d0`.** Slot `0x64e73d0` (→ `0x564a680`, which
     calls `0x422e410`) is called only from `0x2ae41e0` and `0x2cde430`. Nothing in `0x56467d0`
     references `0x422e410` or that slot.
2. **The joined thread uses its own family.** `0x4d99190` is referenced only by RELATIVE slot
   `0x64e86b0`. Each link below is the only reference to its target:
   - `0x4bacee0` ← `0x4d991d5`
   - `0x49da420` ← `0x4bad4c2`, `0x4bad82b`
   - `0x4827e70` ← `0x49da58c`
   - `0x49abeb0` ← `0x48284dc`, `0x49da643`
   - `0x478c610` ← `0x49ad0f7`, `0x49aee0a`, and `0x48d06a0`/`0x48d18f4` in `0x48d0280`

   The closure of `0x4d99190` holds 29,954 functions (60 targets are not FDE starts). It contains
   none of `0x422e410`, `0x3266520`, `0x32caf70`, `0x2fd7260`, `0x332c430` and `0x2f35c20`.
3. **Closure body `0x4d99190`.** It builds an rmp reader on its frame: whole slice at +0/+8, cursor
   at +0x10/+0x18, +0x20 = 1, depth word +0x22 = 0x20, +0x24 = 0. It then calls
   `0x4bacee0(rsp+0x30, rsp, 0)`. A result byte of 9 gives `[r14]` = 0x44 and `[r14+8]` = the
   pointer at `[rsp+0x38]`; any other result gives 0x38 (`0x4d991da`..`0x4d99246`).
4. **`0x4bacee0` (AbciState).** Both arms call `0x49da420` with `rdi` = `rsp+0xa8`: the map arm
   under the key `exchange`, the seq arm when the length is 1. A dword 2 there is the error. On
   success, 0x27a8 bytes are allocated (slots → `0x6355830`) and `memcpy(box, rsp+0xa8, 0x27a8)` runs
   at `0x4bad0ca` (map) or `0x4bada9e` (seq). The seq arm returns tag 9 and the box at +8
   (`0x4badaad`/`0x4badab5`, `movups` at `0x4bae010`/`0x4bae024`). The map arm keeps the box at
   `[rsp+0x38]` (`0x4bad0bf`). Taint from +0xb9a after either call reaches box +0xb9a at both
   copies, and neither copy is reachable without an Exchange call.
5. **`0x49da420` (Exchange).**
   - **Seq arm.** The Locus element is decoded by `0x49abeb0` into `rsp+0x1098`. Its +0xb9a
     reaches the output copy `0x49dc052` (`memcpy([rsp+0xf8], rsp+0x97f8, 0x27a8)`). `[rsp+0xf8]`
     has one writer, `0x49da60e`, which stores the entry `rdi`.
   - **Map arm.** The result of `0x4827e70` in `rsp+0x4060` is copied through `0x49da6e6` and
     `0x49dac5c`. Its +0xb9a reaches the output copy `0x49dad20`
     (`memcpy(r14 = entry rdi, rsp+0x1098, 0x27a8)`).
   - **Other paths** to either output copy, with both decoder calls removed, carry an Err head
     (for example the path that reads a big-endian 16-bit length at `0x49dab01` and calls
     `0x5456120`).
6. **`0x49abeb0` (Locus).**
   - **Named arm.** The key identifier is slot `0x64e3db8` → `0x33de700`. Entry 5 of the field
     table at `0x854178` is `0x49ad0e1`: a duplicate check `cmp byte ptr [rsp+0xf], 4`, then
     `call 0x478c610` at `0x49ad0f7` with the result at `rsp+0xc70`, then its byte +1 goes to
     `[rsp+0xf]`.
   - **Positional arm.** Element 5 is decoded at `0x49aee0a` with the result at `rsp+0x610`; its
     byte +1 goes to `r14b`.
   - **Both arms** store into `[rsp+0x280a]` = Locus `rsp+0x1c70` + 0xb9a (`0x49b06e4`,
     `0x49b113a`). The output copy `0x49adac3` (`memcpy(entry rdi, rsp+0x1c70 | rsp+0xc70,
     0xba0)`) receives the byte at +0xb9a from each call.
   - **Paths that avoid both calls** reach `0x49adac3` only with an Err head. `[rsp+0xf]` starts as
     4 (`0x49ac0a1`), and the end-of-map check `cmp byte ptr [rsp+0xf], 4` at `0x49ae783` sends an
     absent `chn` to the error path.
7. **Emulation.** `0x478c610` runs in the shared interpreter with a reader laid out as in
   `0x4d99190`. Corpus rows use depth 1024, as in the prior packet. Its rows equal the `0x2f35c20`
   rows of `RE-015-node115-chain-decode-emulation` for all 128 inputs. Twelve depth probes (four
   inputs at budgets 0, 1 and 0x20) agree between the copies. A one-element array at budget 0 stops
   both copies at an unmodelled indirect call (`0x31844d1` and `0x4960281`). At budget 1 it gives
   result byte 8; at 0x20 it gives `invalid type` with `Seq`. These functions run for real:
   `0x478c610`, `0x495fc00`, `0x57c26f0`, `0x57c3520`, `0x57c32d0`, `0x57bb490`, `0x57bb2d0`,
   `0x57ba940`, `0x47d2d80`, `0x4892290`, `0x48722a0`, `0x48736b0` and the shared helpers the prior
   packet already lists. The stubs are the same as in the prior packet.

## Inferences

- The byte that `0x5646ba8` compares descends from the peer's Locus `chn`, decoded by `0x478c610`.
  It passes through Locus +0xb9a, Exchange +0xb9a and the box at +0xb9a, and the closure returns
  the box at +8 under tag 0x44. Two links are taken from `RE-012` and `RE-016` and not re-derived
  here: the closure output to `[packet+0x18]`, and the builder and `0x3c2e860` copying
  `in[0..0x1108]`. The `0x2f35c20` copy is not on this path. All of its callers sit below
  `0x422e410`, which the joined thread never reaches and `0x56467d0` does not reference.
- On the whole corpus, `0x478c610` and `0x2f35c20` give the same result tag, chain tag, consumed
  count and error payload. `decode_chain_msgpack` therefore models the decoder on the join path as
  well.

## Implementation and comparison

`src/node115-chain-name-codec/tests/msgpack_chain_vectors.rs` adds
`joined_thread_decoder_vectors_match_the_model`. It compares every `0x478c610` row of `vectors.tsv`
with `decode_chain_msgpack` (result tag, chain tag, consumed bytes, note). It also requires the rows
to follow the prior `0x2f35c20` corpus in order. A Testnet→Mainnet mutant, a corrupted row and a
dropped row must each be rejected.

## Controls

Nine patched copies of the image must fail the check they target: `verify.py` runs only that stage
and requires its message. Every code patch replaces whole instructions (checked).

| Control | Patch | Check that must fail |
| --- | --- | --- |
| M1 | positional store → `[rsp+0x2809]` | named/positional taint |
| M2 | Locus tail copy at `0x49da917` shortened to 0xb70 | Exchange taint |
| M3 | box copy source → `rsp+0xb0` | box taint |
| M4 | field-table entry 5 → entry 6's arm | table check |
| M5 | closure success tag → 0x45 | closure rows |
| M6 | end-of-map `chn` check compares with 5 | "without a chn decode" |
| K1 | `0x49b1142` `mov eax, [rsp+0xf8]` → `mov byte ptr [rsp+0x280a], al` (a later store overwrites the byte) | positional taint |
| K2 | same 7 bytes → `xor byte ptr [rsp+0x280a], al` (a non-move rewrites it) | positional taint |
| K3 | `0x49b06eb..0x49b06fa` → `lea rdi, [rsp+0x7f]; call 0x487d520; jmp 0x49adaac` (a callee given a frame pointer below the byte) | named taint |

All nine are caught. K1–K3 test the kill side of the must-taint. `engine_mutants` in `records.json`
switches each kill rule of the engine off in turn and reruns K1–K3. With the store kill off, K1
escapes; with the other-write kill off, K2 escapes; with the callee clobber off, K3 and K1 escape.
So each rule is exercised by a control.

## Unknowns and limitations

- **No-return assumption.** Calls to `0x141e251`, `0x141e264`, `0x1680cab`, `0x1681da0` and
  `0x1681e40` are treated as not returning. Each FDE has no `ret` and no outgoing or indirect jump,
  and ends in a call. That reading relies on code-generator behaviour; it is not proved from the
  bytes. Unwind edges are not modelled.
- **Map visitor `0x4827e70`.** The verifier does not trace its internal flow: its Locus at
  `rsp+0xbf8` from `0x48284dc` to its result +0xb9a. The Exchange map-arm result starts from that
  function's output.
- **Other unexamined parts.** The two `0x478c610` calls in `0x48d0280`, and which encoding (map or
  array) peers send.
- **Shared builder.** `0x3c13610` also runs from `0x3c13520` (after a `0x422e410` read), `0x2adce40`
  and `0x2cc1120`. Whether those file-based paths feed another chain check is not examined.
- **Path cap.** The 48-state cap can only lose taint; it cannot invent taint.
- **No-alias assumption.** Two kinds of site are assumed not to write the analysed frame: stores
  through a base register whose value is unknown, and callees given argument registers whose value
  is unknown. Only frame pointers that the constant sets resolve are clobbered (0x27a8 bytes each).
  `records.json` (`no_alias_assumption_sites`) counts the sites the taint passes while it is live:
  for the named and positional Locus arms 84 and 33 calls; for the Exchange seq and map arms 137
  calls with 4 stores, and 3 calls; for AbciStateDe 20 calls. The engine does not prove that none
  of these writes the frame. The sibling RE-012 packet makes the same assumption.
