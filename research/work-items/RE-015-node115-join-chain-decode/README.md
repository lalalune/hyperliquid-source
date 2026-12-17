# RE-015: the startup join compares a chain byte decoded by the joined thread's own decoder copy `0x478c610`, not by `0x332c430`

`RE-015-node115-locus-chain-field-and-gate` traced the live `chn` decode to `0x2f35c20` inside the
Locus decoder `0x332c430`. It left one question open: which callers of `0x332c430` feed the state
that the join helper `0x56467d0` builds and compares at `0x5646ba8` (`cmp byte ptr [rax + 0xb9a]`
against the expected byte). The answer is **none**. `0x332c430` runs only below the state.rs file
reader `0x422e410`. The joined thread decodes the peer's state with a separate monomorphized family.
In that family the chain byte comes from `0x478c610`. The verifier follows that byte statically
into the 0x27a8-byte box that AbciStateDe `0x4bacee0` fills in each arm. A path-sensitive
provenance check then shows two things. Every exit of `0x4bacee0` that may return Ok (tag 9)
returns one of those two boxes, and the thread closure `0x4d99190` returns that box under tag
0x44. This step relies on one stated assumption about the Exchange decoder's error values (A1,
under Unknowns). Emulation shows that `0x478c610` gives the same results as `0x2f35c20` on the
whole prior corpus.

- Component ID: `constants` (Global configuration, #3909); task `RE-015`. Continues
  `RE-015-node115-locus-chain-field-and-gate` and reuses the corpus and harness of
  `RE-015-node115-chain-decode-emulation` (pinned by SHA-256 in `verify.py`). Related packets:
  `RE-012-node115-startup-join-input-sources` (the thread and closure `0x4d99190`, and the expected
  byte F+0x959 as the local chain), `RE-012-node115-startup-join-chain-compare` (`r15b`, the local
  operand of the `0x5646ba8` compare), `RE-012-node115-gossip-config-decoder` (the `0x5645c56` chain
  check), `RE-012-node115-startup-join-selection-exits` (the builder input `[packet+0x18]` and the
  `0x5646ba8` compare), `RE-016-state-materialize-3c2e860-115`,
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
  check, Err head), A1 and the no-return assumption below. **unknown**: see the end.

## Reproduce

    python3 research/work-items/RE-015-node115-join-chain-decode/verify.py           # PASS lines, exit 0
    python3 research/work-items/RE-015-node115-join-chain-decode/verify.py --write   # regenerate records.json, vectors.tsv
    (cd src/node115-chain-name-codec && cargo +1.95.0 test --offline --locked --test msgpack_chain_vectors)

A run takes about three minutes. It needs `capstone` and `numpy`.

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
- **Box provenance (`box_return`).** A second analysis, also split by path, follows values rather
  than one byte.
  - **Facts.** Registers and memory cells hold immediates, low bytes, "low byte ≠ k", frame
    addresses, argument pointers, allocations (by call site), addresses inside an allocation, GOT
    slot values and 16-byte register copies. Frame addresses are relative to the entry `rsp`, and
    the stack depth is tracked through `push`, `pop` and `rsp` updates. A `memcpy` with known
    source and size into an allocation marks it as filled at that call. Only the frame and the
    block behind entry `rdi` (the result) are tracked as memory.
  - **Branches.** A `je`/`jne` is decided when its flags come from a `cmp`/`test` on known facts,
    even across up to four instructions that touch neither the flags nor the compared operands.
    Each edge then refines the facts. `cmov` splits the path.
  - **Callees.** Callees of at most 250 instructions are summarised by the same analysis. A summary
    gives:
    - the cells each exit leaves behind `rdi`, and `rax`;
    - the byte ranges the callee may read and write through each argument;
    - the arguments it lets escape;
    - the stack-argument bytes it reads.

    Any other callee may read and write 0x27a8 bytes through every pointer it receives, and keep
    it. A window from a frame address ends at the return address. Its stack-argument reads come
    from a depth scan of its body, which decides stack-probe loops. An import or a register target
    is assumed to read 0x30 bytes. A pointer stored in a cell that a callee may read is exposed to
    it in turn.
  - **Escapes and spoiling.** A pointer stored in untracked memory or kept by a callee escapes.
    Every later call may then write through it. A filled allocation stops counting as a box after
    any of the following:
    - a store through a pointer into it;
    - a call that may write it or keep it;
    - any call after it escaped.
  - **Refusals.** A pointer that is used in a way not followed (arithmetic, part of it, an indexed
    address) has these effects:
    - an argument pointer gets unbounded footprints and escapes;
    - a heap object is spoiled;
    - a frame or result-block pointer refuses the function.

    A refused callee counts as unknown. A refusal in `0x4bacee0` or `0x4d99190` fails the stage.
  - **Check.** At every exit of `0x4bacee0` the result tag byte must be known to be 9 or known to
    differ from 9: an immediate other than 9, or the fact "≠ 9" itself ("≠ k" for another k is not
    enough). Where it is 9, the
    qword at +8 must be an allocation still marked filled by `0x4bad0ca` or `0x4bada9e`. Both
    copies must occur. `0x4d99190` is then run with that summary of `0x4bacee0`: every exit must
    store tag 0x44 or 0x38, and tag 0x44 must come with one of the two boxes at +8.
  - **Joins.** Beyond 64 states at an instruction, only states with the same stack depth, result
    cells, filled boxes and heap values are joined. A joined byte keeps "≠ 9" when every input
    differs from 9; a value whose low byte is unknown (a pointer, for example) may be 9. Escapes are
    united.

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
8. **Box provenance.** `records.json` (`box_return`, `box_a1`) holds the results.
   - **Exits of `0x4bacee0`.** Every exit stores one of three things:
     - a tag known to be 0, 1, 2, 4, 6, 7 or 8;
     - a tag known not to be 9;
     - tag 9 with the box that `0x4bad0ca` or `0x4bada9e` filled.

     Both boxes occur.
   - **The other routes to tag 9 return no box:**
     - The visitor wrappers `0x5455fc0`, `0x5453c10` and `0x545d030` write tag 6 at their `rdi` on
       every exit.
       - At `0x4badd86` and `0x4bade45` that is `rsp+0x2850`. So the copy at `0x4baddb1` is
         reached only with tag 6, and the tag-9 store at `0x4bade64` is never reached.
       - At `0x4badeb5` and `0x4badf2f` it is the result itself.
     - The bin arm `0x47e33c0` (called at `0x4badc01` with the result as `rdi`) ends with tag 6 on
       every exit. Its element reader `0x4e17fd0` returns tag 6, or tag 9 with a zero element, and
       the Exchange-from-u8 decoder `0x55fd890` returns head 2 (Err) on every exit. A zero element
       sends `0x47e33c0` to the tail call `0x47d2d20` (tag 6).
     - The scalar-marker dispatcher `0x341ff00` (slot call at `0x4bacfce`) writes 1, 2 or 6.
   - **A1.** A1 is applied on the Err edges of `cmp dword ptr [rsp+0xa8], 2` after both Exchange
     calls (`0x4bad4cf`, `0x4bad838`).
     - Without A1, the same run also finds exits with tag 9 and an unknown +8.
     - A run without A1, in which only `0x4bad51f` (`cmp r13b, 9`) and `0x4bad873` (`cmp al, 9`)
       are held to their not-9 side, finds none.

     So A1 matters only at those two branches, which test the copied Exchange error byte.
   - **Closure `0x4d99190`.** It returns tag 0x44 only with one of the two boxes at +8, and tag 0x38
     otherwise.
   - **Callee summaries.** 49 of the 55 callees reached are summarised. The other six:
     - `0x49da420` is excluded;
     - `0x4a47c50`, `0x4854da0` and `0x635c6d0` have more than 250 instructions;
     - `0x1680500` has an unresolved indirect jump;
     - `0x48722a0` is refused at `0x48722a8`, where `mov eax, edi` truncates its `rdi`.
   - **Stack arguments.** The depth scan bounds the stack-argument reads of every direct target. It
     resolves the probe loop of `0x49da420`, which reads none. Only the import call `0x141e4be` (in
     `0x141e3a0`) and the register call `0x4df4861` (in `0x4df4820`) get the 0x30-byte default.
9. **The other `0x478c610` caller decodes the gossip config.** `records.json`
   (`gossip_config_chain`) holds the results.
   - **Type.** `0x48d0280` builds six field names as error `&str` values (`lea rax, [rip + name]`,
     then the pointer and length at `[rsp+0x10]`/`[rsp+0x18]`):

     | Field | Site | String |
     | --- | --- | --- |
     | `root_node_ips` | `0x48d1169` | `0x90f957` |
     | `try_new_peers` | `0x48d154a` | `0x90f964` |
     | `chain` | `0x48d15b0` | `0x90e9a5` |
     | `reserved_peer_ips` | `0x48d206b` | `0x90f971` |
     | `n_gossip_peers` | `0x48d2113` | `0x90f982` |
     | `split_client_blocks` | `0x48d2017` | `0x90f990` |

     The `.rodata` text right after `split_client_blocks` is `struct GossipConfigInner`.
   - **Chain arms.** The named arm checks its duplicate slot (`cmp byte ptr [rsp+0x40], 4` at
     `0x48d068d`) before `call 0x478c610` at `0x48d06a0`. The positional arm calls it at
     `0x48d18f4`.
   - **Callers.** `0x48d0280` is entered only from `0x50dbf7b` in `0x50dbcb0`. `0x50dbcb0` is entered
     only from `0x57d263d` in `0x57d25e0` and `0x57d304d` in `0x57d2f80`.
   - **Not run by the join's calls.** Neither `0x48d0280` nor `0x50dbcb0` is in the closure of
     `0x4d99190` (29,954 functions), the join helper `0x56467d0` (4,946) or the builder `0x3c13610`
     (3,924). This is a call-graph result. `0x48d0280` does not run inside the joined thread, the join
     helper or the builder, so its decode does not produce the peer byte `[rax+0xb9a]`. It does not
     show that the decoded value stays away from the compare: values also travel through memory.
   - **Positive control.** The same walk from `0x57d25e0` (905 functions) and from `0x57d2f80`
     (1,233) reaches `0x48d0280` and `0x478c610`.
   - **The compare's other operand is a `GossipConfigInner.chain` byte.** Two RE-012 packets derive
     this. `verify.py` checks only their instruction rows (`local_operand_rows`).
     - `RE-012-node115-startup-join-input-sources`: the constructor `0x2af45f0` clones the
       `GossipConfigInner` record. Its byte `+0x42` is `chain` (named by the `Debug` formatter
       `0x5656a20`). The poll `0x2ad7140` carries that byte to `F+0x959`
       (`0x2ad8679 mov byte ptr [rbx + 0x959], cl`).
     - `RE-012-node115-startup-join-chain-compare`: `0x2ad9ec1 movzx ecx, byte ptr [rbx + 0x959]`
       feeds the slot call at `0x2ad9fcc` (slot `0x64e7388` → `0x56467d0`). There,
       `0x56467e9 mov r15d, ecx` is the only `r15` definition that reaches
       `0x5646ba8 cmp byte ptr [rax + 0xb9a], r15b`.

     So the configuration's `chain` byte is the local operand `r15b`. The peer's Locus `chn`
     (observations 2–8) is the other operand.
   - **A second chain check.** `RE-012-node115-gossip-config-decoder` reports that `0x5645c56`
     (`cmp bpl, byte ptr [rsp + 0x172]`, in `0x5644fd0`) compares the requested chain byte with the
     loaded one. `0x5644fd0` calls the startup loader `0x57d25e0` at `0x56450c3`. Both rows are
     checked.
   - **Census between the decoder and the constructor** (`upstream_callers`, call edges only):
     - `0x57d25e0` ← `0x56450c3` in `0x5644fd0`, `0x57d2392` in `0x57d2200`;
     - `0x57d2f80` ← `0x5a62925` in `0x5a628d0`, `0x5a84ae9` in `0x5a82670`;
     - `0x5644fd0` ← RELATIVE slot `0x64e74d0` only. That slot is called from `0x2af46b4` in the
       constructor `0x2af45f0`, from `0x2cbbda8` in `0x2cbbbe0` and from `0x5644c70` in
       `0x5644c40`.

## Inferences

- The byte that `0x5646ba8` compares descends from the peer's Locus `chn`, decoded by `0x478c610`.
  It passes through Locus +0xb9a, Exchange +0xb9a and the box at +0xb9a. The closure returns that
  box at +8 under tag 0x44. That last step joins two results. `abci_taint` shows that the block
  copied at `0x4bad0ca`/`0x4bada9e` carries `chn` at +0xb9a. `box_return` shows that the pointer
  returned is the allocation those copies filled, with no write possible in between, under A1 and
  the no-alias assumption.
- Two links are taken from `RE-012` and `RE-016` and not re-derived here: the closure output to
  `[packet+0x18]`, and the builder and `0x3c2e860` copying `in[0..0x1108]`.
- The `0x2f35c20` copy is not on this path. All of its callers sit below `0x422e410`, which the
  joined thread never reaches and `0x56467d0` does not reference.
- The node's gossip configuration has its own `chain` field (`GossipConfigInner`), decoded by the
  same copy `0x478c610` in `0x48d0280`. That decode does not produce the peer byte `[rax+0xb9a]`,
  because it does not run in the join's call closures. The configuration's `chain` byte is the
  compare's local operand `r15b` instead (RE-012 packets). By the census edges, the constructor
  `0x2af45f0` reaches the loader `0x5644fd0`, which reaches `0x48d0280`. The values are not traced
  through those functions, so it is not shown here that the cloned record is the decoded one.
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

Eighteen patched copies of the image must fail the check they target: `verify.py` runs only that
stage and requires its message. Every code patch replaces whole instructions (checked).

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
| M9 | `0x4badc95` `mov rax, [rsp+0x38]` → `[rsp+0x40]` (the map-arm exit reads another slot) | box provenance |
| M10 | `0x4badaad` `mov [rsp+0x90], r15` → `r12` (the seq-arm exit stores a frame address) | box provenance |
| M11 | `0x5453c75` `call 0x4892290` → `mov byte ptr [rbx], 9; nop` (the bytes visitor returns tag 9) | box provenance |
| M12 | `0x55fd8fd` `mov qword ptr [rbx], 2` → `0` (Exchange from u8 succeeds; the bin arm boxes its value) | box provenance |
| M13 | `0x4badaa4` `cmp ebp, 1; jne` → `mov rdi, r15; call 0x4892290; nop` (a callee writes the filled box) | box provenance |
| M14 | same 9 bytes → `mov [r14+0x40], r15; call 0x4892290` (the box escapes, then a call) | box provenance |
| M15 | same 9 bytes → `mov byte ptr [r15], 0; nop` (a store into the filled box) | box provenance |
| M16 | `0x4badaa4..0x4badabd` (25 bytes) → `lea rdi, [rsp+0x88]; mov byte ptr [rdi], 9; mov [rdi+8], r15; call 0x61d4740; nop` (the result block gets tag 9 and the filled box; a summarised callee given the block reads the box pointer at +8 and writes through it) | box provenance |
| M17 | `0x4badaa4` `cmp ebp, 1; jne` → `cmp al, 5; jne 0x4badb65; nop`, and `0x4badb65` `mov byte ptr [rsp+0x88], 4` → `mov byte ptr [rsp+0x88], al; nop` (that error exit's tag is known only to differ from 5, so it may be 9 with no box at +8) | box provenance |

`0x61d4740` is a 12-byte FDE, `endbr64; mov rax, qword ptr [rdi + 8]; mov dword ptr [rax + 8], esi;
ret` (checked). Its summary reads bytes 8–16 through `rdi` and writes nothing through `rdi` itself.

**Direct checks** (`engine_checks`) fix the verdicts of three functions on synthetic states:
- `exit_kind`: tag 9 with the filled box is Ok. Tag 9 with an allocation not marked filled, or with a
  frame address, is rejected. Tag 4 and a tag known not to be 9 are error exits. A tag known only
  not to be 5, and an unknown tag, are rejected.
- `fl_join`: bytes 4 and "≠ 9" join to "≠ 9". Byte 4 joined with 9, with "≠ 5", with a frame
  address or with an allocation gives unknown. Equal values are kept.
- `fl_reach`: a callee that may read the cell holding the box pointer spoils and exposes the box. A
  read range that misses the cell leaves the box filled.

All eighteen controls are caught and all sixteen checks hold. K1–K3 test the kill side of the
must-taint, and `engine_mutants` in `records.json` switches each of its kill rules off in turn and
reruns K1–K3:
- with the store kill off, K1 escapes;
- with the other-write kill off, K2 escapes;
- with the callee clobber off, K3 and K1 escape.

`box_engine_mutants` does the same for the six rules of the box engine (`BOX_RULES`). It reruns
M13–M17 and the direct checks with each rule off:
- argument rule off: M13 escapes;
- escape rule off: M14 escapes;
- store rule off: M15 escapes;
- reach rule off (pointers found in callee-readable memory): M16 escapes and the first reach check
  fails;
- exit-tag rule off (any "≠ k" tag counts as an error exit): the `0x4bacee0` exit check no longer
  catches M17, and the "≠ 5" exit check fails. The closure check still rejects M17: the "≠ 5" tag
  may be 9 at `0x4d991da`, so `0x4d99190` may return tag 0x44 with an unknown +8;
- join rule off (an unknown low byte not counted as possibly 9): no control escapes, and the join
  checks with a frame address and with an allocation fail. No patched image here reaches a join
  where this rule decides a verdict.

So every rule that the two sweeps switch is exercised by a control or a direct check. The reach,
exit-tag and join rules are the three mutations of `verify.py` that the round-3 review found
surviving every earlier control. Only these switchable rules are mutation-tested. The rest of both
engines is not: for example constant propagation, the CFG and jump tables, `fl_refine`, summary
footprints and the frame bookkeeping.

`records.json` is written with `PYTHONHASHSEED=1`. A check run in a separate process with
`PYTHONHASHSEED=7` reproduces `records.json` and `vectors.tsv` exactly.

## Unknowns and limitations

- **No-return assumption.** Calls to `0x141e251`, `0x141e264`, `0x1680cab`, `0x1681da0` and
  `0x1681e40` are treated as not returning. Each FDE has no `ret` and no outgoing or indirect jump,
  and ends in a call. That reading relies on code-generator behaviour; it is not proved from the
  bytes. Unwind edges are not modelled.
- **Map visitor `0x4827e70`.** The verifier does not trace its internal flow: its Locus at
  `rsp+0xbf8` from `0x48284dc` to its result +0xb9a. The Exchange map-arm result starts from that
  function's output.
- **Other unexamined parts.**
  - Which encoding (map or array) peers send.
  - The value path of the decoded `GossipConfigInner` from `0x48d0280` through `0x50dbcb0`,
    `0x57d25e0`/`0x57d2f80` and `0x5644fd0` to the record that `0x2af45f0` clones (and so to
    `F+0x959`). Observation 9 gives call edges only. The `0x5645c56` check and the join compare's
    local operand are taken from the RE-012 packets.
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
- **Box provenance assumptions.**
  - **No-alias.** Stores through bases of unknown value, and callees that are not summarised and
    are given argument registers of unknown value, are assumed not to write the frame, the result
    block or a filled box. The `box_return` record counts 2 such stores and 8 such calls.
  - **ABI.** Callees preserve `rbx`, `rbp`, `r12`–`r15` and `rsp` (SysV ABI).
  - **Unknown callees.** A callee that is not summarised writes only within 0x27a8 bytes after each
    pointer it can reach; from a frame address, the window ends at the return address. An import
    or register target reads at most 0x30 bytes of stack arguments.
  - **A1 (inference).** When `0x49da420` returns head 2 (Err), the error tag byte at +8 is not 9.
    - **Why.** The result of `0x4bacee0` uses tag 9 for Ok and copies the Exchange error byte into
      its own tag on the not-9 paths (for example `0x4bad8aa`). The closure reads tag 9 as Ok. So 9
      is the niche of the rmp-serde error type, which no error value uses.
    - **Scope.** The bytes of `0x49da420` (3834 instructions) are not analysed to prove this. A1
      decides only the branches `0x4bad51f` and `0x4bad873` (`box_a1`).
- **Box provenance limits.** Unwind edges are not modelled. Callees refused or not summarised are
  treated as unknown, which can only lose facts, not invent them.
