# RE-010 #3924 · Gov-propose entry handler, three router copies, interpreted on boundary vectors

- Component ID: action-dispatch (issue #3924, same-size triplet item: gov_propose, action 49).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `b79bcc3d07`. Static ELF reads and the offline interpreter `tools/x86_115.py` only;
  the node was not executed.
- Claim status: addresses, offsets, constants, branch order, the call/stub contracts and the 20-row table are
  observations from the bytes (interpreted). Names (title, description, category, supply, creator) are inferences that
  follow [RE-010-node115-governance-handlers](../RE-010-node115-governance-handlers/README.md).
- Scope included: the three handler bodies 0x2484830 (central), 0x59daa80 (timed), 0x59daf10 (recording), 1,154 B
  each, and their handling of the reply. Excluded: the callees behind slot 0x64e5bc8 (0x3c47b60, supply snapshot) and
  slot 0x64e5bd0 (0x3c348b0, proposal creator), the identifier function 0x421dc00 (modelled by
  [RE-005-node115-event-context-id](../RE-005-node115-event-context-id/README.md)), the wrappers, and byte identity.
  No byte window is registered: this packet is behaviour evidence, not a compiled-body match.
- Prior work: [RE-010-node115-governance-handlers](../RE-010-node115-governance-handlers/README.md) (handler
  prose, creator checks) and [RE-010-node115-proposal-exclusion-iterator](../RE-010-node115-proposal-exclusion-iterator/README.md)
  (pins the supply call-site ranges of this body); neither interprets the handler. Not counted as new here.

## Reproduce

```bash
p=research/work-items/RE-010-node115-gov-propose-entry
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives cases.tsv from #115 and runs the 7 controls (~10 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test gov_propose_entry_115)
```

Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

FDEs (exact starts, exclusive ends): 0x2484830..0x2484cb2, 0x59daa80..0x59daf02, 0x59daf10..0x59db392. The
[entry inventory](../RE-010-node115-action-entry-inventory/entries.tsv) lists them as the arm-49 callees of the
wrappers 0x2c1f910, 0x55509c0 and 0x550d6a0. Arguments: rdi reply (0x80 B), rsi payload (action +8), rdx caller
(20 B), rcx exchange state.

The three copies decode to 245 instructions each and are equal once call targets, rip displacements and branch targets
(as instruction indices) are masked, except: (a) 10 instructions per non-central copy use `[rsp]` where the central
copy uses `[rsp+8]` and vice versa (the held-vector capacity and the title-clone pointer swap spill slots); (b) the
recording copy reads the mode byte at state +0x170a and passes the staking state at +0x18f8 instead of +0xb9a and
+0xd88 (the same second layout as the sibling spot-deploy body in the RE-005 packet). The timed copy uses +0xb9a/+0xd88.
Direct calls: 0x421dc00, the error drop glue (0x2436940 central, 0x5951270 timed and recording) and the panic
0x63f0a50. Slots (R_X86_64_RELATIVE): 0x64e5bc8→0x3c47b60, 0x64e5bd0→0x3c348b0, allocator 0x64df480→0x6355830,
allocation error 0x64df498→0x141e264, deallocator 0x64df4a0→0x635de30; memcpy 0x64df508 is an import.

Order observed in the central copy (witness bytes in `verify.py`):

1. 0x2484844..0x2484857: mode byte 3 → error 0x91 (reply byte 0xf, word at +0x10), nothing called.
2. 0x2484862: only if the u32 at state +0 is 1, 0x421dc00(mode, state +0x28, state +8, 0) fills the 32-byte
   identifier; otherwise it is zero. This happens before the native-token test.
3. 0x2484894..0x24848be: the byte at state +0x80 zero → error 0x10a (supply not called). The 0x10a error is built
   eagerly at rsp+0xf0 and dropped through the drop glue when the token exists (`ok_or` shape).
4. 0x2484923: slot 0x64e5bc8 with (state +0x90, token qword at +0x88, &state +0x80, staking state). A result word other
   than 0x1a2 is copied as the whole 0x70-byte error, before any length test.
5. 0x2484948: payload title (String at +0) length above 100 → 0x158; reply +0x18 holds the payload pointer (stale
   payload). The held vector (Ok +8 cap, +0x10 ptr, 32-byte rows) is freed with `sdallocx(ptr, cap*32, 0)`.
6. The title is cloned (capacity = length, no allocation when empty), then 0x2484a45/0x2484a7f: description (String
   at +0x18) length above 1,000 → 0x158 with reply +0x18 = payload +0x18; the title clone and the vector are freed.
7. The description is cloned and a 0x80-byte proposal is built at rsp+0xf0: title (+0), description (+0x18),
   identifier (+0x30), supply Ok +0x30 qword (+0x50), the 12-byte time at state +0x60 (+0x58), the caller (+0x64),
   the mode byte (+0x78) and payload byte +0x59 (+0x79). Slot 0x64e5bd0 gets (staking state, &proposal).
8. 0x2484bc9..0x2484bed: 0x1a2 → reply byte 0xb with the identifier at +1; otherwise the 0x70-byte error is copied.
   The vector is freed on both paths.

[cases.tsv](cases.tsv) is the table derived by running each copy on 20 scenarios (modes 0..3, identifier word 0/1,
native present/absent, supply Ok/Err, title lengths 0/5/50/99/100/101, description lengths 0/5/999/1000/1001, held
rows 0/1/2, creator Ok/Err). Stubs follow the contracts above; the creator stub decodes the proposal and checks the copied
string bytes. All three copies give the same table. Rows include the event arguments, the supply arguments, the decoded
proposal, allocation sizes and deallocations (pointer:size:flags). Corruption controls (each must change the table):
mode gate 3→4 (2 rows), identifier word 1→2 (16), native branch inverted (16), title limit 0x64→0x65 (2), description
limit 0x3e8→0x3e9 (1), category displacement 0x59→0x58 (10), success tag 0xb→0xc (9).

## Implementation and comparison

`src/action-dispatch/tests/gov_propose_entry_115.rs` (MIT) reads cases.tsv and runs arm 49 of the dispatcher
(`Admission::handle` → `AccountState::governance_propose`) on the same inputs: mode, `event_words` = [state +0x28,
state +8] when the word is 1, `native_token_exists`, a supply that overflows (0xc3) when the node row's supply failed,
and title/description strings of the row's lengths. It requires the node's handler outcome: 0x91, 0x10a, the
propagated supply error, 0x158 for either string, a duplicate-identifier 0x112 for the creator-error row, and for
rows that reach the creator the identifier `event_context(mode, a, b, 0)` (or zero) with the creator's own checks of
the governance-handlers packet (title 1..50 → else 0x10f, description 1..1,000 → else 0x110). It passes on the current
model, so no model change was needed. Negative controls on the Rust side (each applied alone, then reverted): the
description limit 1,000→1,001 fails (0x110 instead of 0x158); moving the native-token test after the supply fails
(0xc3 instead of 0x10a, row `no_native_supply_error`); swapping the two event words fails (different identifier).

Not modelled in Rust (no behavioural effect at this boundary): the stale payload qwords of the 0x158 and 0x10a errors,
the copy of an arbitrary supply error (the model has one overflow error), and the creator receiving the raw supply value
(the model computes it). A byte-identity attempt (offline rustc 1.95.0 probe, kept out of this packet) reached 0.80
normalized instruction similarity; the remaining differences are the eager 0x10a error's stale +8 copy and a supply
result copy split, so no window is claimed.

## Results and limitations

20 scenarios × 3 copies interpreted, all equal; 7/7 binary controls and 3/3 model controls detected. No gate change and
no byte-window credit. Unknown: why the recording copy reads the second state layout (+0x170a/+0x18f8) while the timed
copy does not; the internals of 0x3c47b60 and 0x3c348b0 beyond the governance-handlers packet. Next: byte identity of
0x2484830 (start from the `?`-inside-call-argument spelling for the supply call, which fixed the frame layout), or
interpret 0x3c348b0 on the same proposal records.
