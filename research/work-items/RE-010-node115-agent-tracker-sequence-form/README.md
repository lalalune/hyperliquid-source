# RE-010 #3914: the AgentTracker sequence form puts element i at `+0x48*i`, so the `0x1ed2a5b` member lands at `+0xd8`

- Component ID: `l1-shared` (issue #3914). This answers the open item of `RE-010-node115-nonce-map-identity`
  ("The sequence form (`0x1ed2a5b`) ... not followed"). It is the next question of
  `RE-010-node115-agent-tracker-restore-link`.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `87778dc36`. No reference source is used. The word-level engine is
  `RE-010-node115-agent-tracker-restore-link/verify.py`, loaded by path and pinned by SHA-256 `99663a9d...`.
- Claim status: static observations of the target bytes. The paths are decoded by the shared
  `tools/x86_115.py` decoder, and the census uses capstone. Nothing is executed.
- Scope included: the `[` arm of the AgentTracker decoder `0x1ed1180` ("struct AgentTracker with 5 elements",
  exact FDE `0x1ed1180..0x1ed3f0e`), walked from the entry to the return. There are four success paths
  (elements 3 and 4 each present or absent). Also included: the arms for absent elements, the decoder call
  sites of both forms, the two "missing field" arms of the object form (labels only), the field-name table
  and the empty-table constant.
- Scope excluded: the decoder bodies; the object form's data flow (its `+0xd8` result is in
  `RE-010-node115-nonce-map-identity`); the depth-guard path with the guard disabled; error and unwind paths;
  what `0x29af3c0` computes; a Rust implementation.

## Question

Where does the sequence form put the member decoded at `0x1ed2a5b`, and the other four elements? What does it do
when an element is missing?

## Reproduce

```sh
python3 research/work-items/RE-010-node115-agent-tracker-sequence-form/verify.py
```

The script checks the digest, the FDE and the memcpy slot. It walks the four paths and checks all 45 output
words and five intermediate slots of each. It checks the labelled arms, the census, the name table and the
constants, then reruns the analysis under 14 one-byte patches. It takes about 2 s.

## Evidence

All addresses are VAs. Each path gives every conditional branch a stated outcome (`BASE`, `ELEMENT3`,
`ELEMENT4` in `verify.py`). The input starts with `[`, and the depth guard is enabled and passes.

1. Dispatch. `cmp esi, 0x5b; je 0x1ed19ff` (`0x1ed121e`) selects the sequence arm.
   `cmp esi, 0x7b; jne 0x1ed32bd` (`0x1ed1227`) selects the object arm. The arm stores the SeqAccess
   `{de, first = 1}` at `rsp+0x1d0` (`0x1ed1a33`, `0x1ed1a3b`).
2. Elements. Each element first calls `0x1dbe700` (`rdi = rsp+0x240`, `rsi = rsp+0x1d0`), here called
   has_next: byte 0 of its result is the error tag and byte 1 says whether an element follows. If byte 1
   is set, the arm calls the element decoder (`rdi = rsp+0x240`, `rsi` = the deserializer). A first
   word other than `0x8000000000000000` means Ok, and the arm then saves the nine words:

   | element | has_next | call | decoder | saved at | output |
   |---|---|---|---|---|---|
   | 0 | `0x1ed1a53` | `0x1ed1b05` | `0x1e363c0` | `rsp+0x3b8` | `+0x0` |
   | 1 | `0x1ed1c48` | `0x1ed21bd` | `0x1e2c090` | `rsp+0x1f8` | `+0x48` |
   | 2 | `0x1ed2330` | `0x1ed236a` | `0x1e30f40` | `rsp+0x180` | `+0x90` |
   | 3 | `0x1ed23fa` | `0x1ed2a5b` | `0x1e2e860` | `rsp+0x40` | `+0xd8` |
   | 4 | `0x1ed2df1` | `0x1ed2e87` | `0x1e33cd0` | `rbp`, `r13`, `rbx`, `rsp+0x90`, `r15`, `r12` | `+0x120` |

3. Assembly and return. `0x1ed2f93..0x1ed3125` writes elements 0 to 3 at `rsp+0x240 + 0x48*i`. It copies
   0x120 bytes to `rsp+0x578` (`0x1ed30f7`) and stores element 4 at `rsp+0x698`. After the depth restore and
   end_seq `0x1d77cf0` (`0x1ed1b63`), the arm copies 0x168 bytes back to `rsp+0x240` (`0x1ed1b80`). It tests
   word 0 there, which is element 0's word 0 (`0x1ed1ba3`), and tests the end_seq result (`0x1ed1bc9`).
   Finally it copies 0x158 bytes to `rsp+0x6e0` (`0x1ed2153`) and then to `out+0x10` (`0x1ed217d`). `out` is
   the entry `rdi`, kept in `r14` (`0x1ed1191`). It writes `out[0]`, `out[1]` from `rbx`, `r15` and returns
   `rax = out`. So the 0x1ed2a5b words travel `rsp+0x240 -> rsp+0x40 -> rsp+0x318 -> rsp+0x650 -> rsp+0x318 ->
   rsp+0x7a8 -> out+0xd8`.
4. Missing elements.
   - Elements 0 and 2 are required. A missing element reaches `invalid_length(0)` (`xor edi, edi` at
     `0x1ed25d8`) or `invalid_length(2)` (`mov edi, 2` at `0x1ed25f5`), both calling `0x2cf1300`. These are
     the only `0x2cf1300` calls in the function.
   - Elements 3 and 4 are defaulted. Each calls `0x29af3c0` with `rdi = 0x6420040` (`0x1ed2d87`, `0x1ed2f77`)
     and builds `{0, 8, 0, w0..w3, k0, k1}`. `w0..w3` are the four words at `0x6422a30`: the first is
     relocated to `0x450150` and the other three are zero. `k0, k1` are the two words returned by `0x29af3c0`.
     The walks place these at `+0xd8` and `+0x120`. The object form's default for `address_to_nonce_set` has
     the same shape (`RE-010-node115-nonce-map-identity`).
   - Element 1 is defaulted. `0x1ed21a7` goes to `0x1ed22b0`, which writes `{0, 8, 0, w0..w3}` and a key pair
     into the element-1 slot. The key pair is read from thread-local storage (`fs:`) and incremented. The
     arm rejoins at `0x1ed2320`, the has_next call for element 2. capstone lists this arm in `facts.json`; it
     is not walked, because the shared decoder has no segment-prefix support.
5. Names. Each of the five decoders is called exactly twice in `0x1ed1180`, once per form. The object-form
   sites are `0x1ed17f0`, `0x1ed16e3`, `0x1ed176a`, `0x1ed1953` and `0x1ed1877`. The name table at
   `0x5d2e07` (101 bytes, `RE-004-node115-nonce-key-decode/tracker-fields`) is `user_to_main_agent`,
   `user_to_extra_agents`, `agent_to_user`, `address_to_nonce_set`, `user_to_pending_agent_removals`. The
   object form uses the "missing field" template `0x4325c4` only twice, with names `0x5d2e07` (18 bytes)
   and `0x5d2e2d` (13 bytes). These are names 0 and 2, the two elements that the sequence form requires.

Controls (in `facts.json`): fourteen one-byte patches each break a claim. They patch each element's save
offset; element 3's assembly read and write; the copy sizes 0x120 and 0x168; element 4's store; the final
copy source; word 1 (8 to 9) of the element 3 and element 4 defaults; element 3's presence test (`jne` to
`je`); and element 3's call target.

## Results and limitations

| position | name (table order) | decoder | output | when absent |
|---|---|---|---|---|
| 0 | `user_to_main_agent` | `0x1e363c0` | `+0x0` | `invalid_length(0)` |
| 1 | `user_to_extra_agents` | `0x1e2c090` | `+0x48` | default (inline keys) |
| 2 | `agent_to_user` | `0x1e30f40` | `+0x90` | `invalid_length(2)` |
| 3 | `address_to_nonce_set` | `0x1e2e860` | `+0xd8` | default (`0x29af3c0`) |
| 4 | `user_to_pending_agent_removals` | `0x1e33cd0` | `+0x120` | default (`0x29af3c0`) |

- Traced: on all four paths, all 45 output words. The `0x1ed2a5b` member, or its default, is at `+0xd8`,
  as in the object form.
- The name column for positions 1 and 4 relies on table order. The object-form missing-field arms anchor
  positions 0 and 2. `RE-010-node115-nonce-map-identity` (`0x1e2e860` -> `+0xd8`) and `tracker-fields`
  (`user_to_pending_agent_removals` -> `0x1e33cd0`) anchor positions 3 and 4.
- Assumptions:
  - A decoder writes only its 0x48-byte result at `rdi`. has_next writes only its 0x10-byte result at `rdi`
    and the `first` word of the SeqAccess (`rsi+8`), not the deserializer pointer.
  - end_seq and `0x29af3c0` receive no frame pointers; the walks record their arguments.
  - The deserializer and the output do not alias this frame.
- Not shown:
  - the object form's placement of the other four fields, and the provenance of the slots that its
    missing-field arms test (`[rsp+0x10]` at `0x1ed1d85`, `[rsp]` at `0x1ed24cf`);
  - whether has_next can return true after returning false (the path with element 3 absent and element 4
    present is walked but may be unreachable);
  - the path with the guard disabled.
- No component gate is requested. All four `l1-shared` gates stay false.

Next question: trace the object form's other four fields from their saves (`0x1ed1702`, `0x1ed1789`,
`0x1ed180f`, `0x1ed189e`) to the output. Show that `[rsp+0x10]` and `[rsp]`, which the two missing-field arms
test, hold `0x1e363c0` and `0x1e30f40` results, so that both forms are tied to the names for all five fields.
