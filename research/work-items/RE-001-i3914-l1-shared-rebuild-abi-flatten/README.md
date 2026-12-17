# RE-001 #3914: event-context ABI word materialization

- Component: l1-shared, event-context ID ABI preimage dependency.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source checkout: `cafbb66a740ec8450661b020d54a9e151d287650`; main initially inspected at `42a0081a4`, and fetched/rechecked before commit at `f0b1f97c8`.
- Status: static composition evidence, independently authored Rust collector, retained full-extent compiler mismatch. No new byte coverage or gate request.
- All addresses are linked ELF virtual addresses. Captured code is only read; no emulation, node execution, hashing, signing or networking is part of replay.

## Missing dependency resolved

The earlier `RE-005-node115-event-context-id` packet explicitly left the three-token flatten step `0x169bf30` unread. This packet checks the actual state passed to it by `0x169e350`, linking the event adapter's three unsigned tokens to the final byte-vector materialization. Both partial-word flags are zero, the current pointer equals the allocation base, and the end is `base + word_count*32`. Consequently this invocation copies complete words in order; it neither inserts a length prefix nor reverses or truncates their bytes. Combined with the previously established Uint head production, the event preimage is exactly three 32-byte big-endian words (96 bytes).

This is a **new event-path composition check**, not discovery or a new reconstruction of the generic collector. The domain-separator packet already has a complete 602-byte compiler comparison for `0x169bf30`. Its comparison and ten relocation operands are replayed here, with existing source and target digests. No coverage is added for that existing window. The separate minimal Rust collector in this packet measures **600 versus 602 bytes**, not identity. Register allocation, stack size and code placement differ; unequal bodies are never truncated, padded or normalized into a match.

## Observations and interpretation

`check.py` authenticates the whole ELF, reads actual `.eh_frame` boundaries, completely decodes three FDEs and validates every direct internal jump destination:

| FDE | Bytes | Role |
| --- | ---: | --- |
| `0x44e6af0..0x44e6c34` | 324 | Event adapter: constructs three tag-4 tokens, calls encoder slot |
| `0x169e350..0x169e59b` | 587 | Generic encoder: produces words and constructs collector input |
| `0x169bf30..0x169c18a` | 602 | Generic owned-word iterator collection, including cleanup |

The adapter loads the three input u64s at offsets 0, 8 and 16; stores them in token low limbs; zeroes all three high limbs; uses tag 4 at token offsets 0, 40 and 80; passes count 3. Its encoder slot `0x64e0140` has ELF RELATIVE destination `0x169e350`. The existing class and head tables at `0x47b72c` and `0x47b754` are checked for tag 4, reaching `0x169dce3` and `0x169dfd4` respectively. Uint classification/head production remains the prior event/domain packets' semantic evidence; the entire generic token graph is not reconstructed again here.

At `0x169e44a..0x169e4a2`, the encoder reads its word vector, scales length by 32, then prepares the state relative to `RSI = rsp+0x48`:

| State offset | Observed value |
| --- | --- |
| 0, 56 | zero front/back presence flags |
| 112, 120 | allocation base, current word pointer (equal) |
| 128 | word allocation capacity |
| 136 | end = base + 32 * word count |

The collector sums live front/middle/back byte lengths with overflow checks, allocates the result, handles optional partial words, copies each middle word with two 16-byte loads/stores (`0x169c080..0x169c0a2`), frees the owned word allocation, and writes capacity/pointer/length at result offsets 0/8/16. In this caller both partial-word branches are inactive. The loop advances both source and output by 32, preserving order and all bytes. The inferred standard-library type is `Flatten<vec::IntoIter<[u8;32]>>`; the offsets and instructions are observations, and the standard type is corroborated by prior compiler evidence and the independent probe, not assumed from a comment seed.

`records.json` preserves FDE hashes, CFG edges, direct calls, resolved local slots, selected raw caller instructions, all ten reused operand bindings, and complete minimal compiler bytes/relocations. `observations.asm` is only the 602-byte collector, not a whole-node dump. The existing source comparator masks only its ten actual four-byte relocation fields (562 remaining bytes equal). The new 600-byte candidate receives **no relocation-qualified or aligned-byte credit**. Allocator, import runtime behavior, panic source metadata and whole-ELF closure remain separate.

## Replay and controls

From repository root, Linux x86-64, entirely offline:

```sh
python3 research/work-items/RE-001-i3914-l1-shared-rebuild-abi-flatten/check.py
bash research/work-items/RE-001-i3914-l1-shared-rebuild-abi-flatten/replay.sh
```

No-argument replay only writes ignored `work/` build outputs. It builds with locked local dependencies, two jobs, rustc 1.95.0 (`59807616e`, LLVM 22.1.2), release opt-level 3, overflow checks, ThinLTO, and `-C save-temps`. `EVENT_FLATTEN_TARGET_DIR` selects a second isolated build directory. Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33 decode static evidence. The diagnostic-only `--write --objects DIR` regenerates packet records; ordinary replay does not use it. The Rust collector and tests are MIT, independently authored; reused vendored dependencies retain their licenses.

Tests cover 28,886 front/back consumption combinations over zero through five words, including empty middle ranges and partially consumed words; 1,331 boundary triples from zero through `u64::MAX`, compared with the existing event ABI-preimage reconstruction; and reversed order, incorrect width and empty controls. These execute only authored Rust. Structural negative controls change the caller's scale, an empty partial-word flag, the loop stride and token tag; all are rejected. Wrong artifact digest and wrong FDE end are also rejected. They test the evidence checker, not resilience of a running node.

`validation.txt` records exact successful checks and the retained mismatch. The seed catalogue contains no inferred candidates. Range-based current-main overlap finds the existing collector in `RE-005-node115-domain-separator`; it is explicitly reused, not double-counted. The token-pair/triple packet remains unchanged.

## Limits and next question

This closes the event path's **word-to-byte materialization** dependency under the established three-Uint producer and successful allocation. It does not recover the whole generic encoder, original compiler context, allocator behavior, loaded libc implementation, or event hashing/overlay behavior. The independent probe is a semantic reconstruction with a measured code mismatch; the previously registered exact collector came from a broader dependency build.

An optional fresh ethabi probe was blocked by `error: no matching package named ethabi found` in offline resolution. No download was attempted. Reused ethabi evidence was therefore checked from retained compiler output, not advertised as newly rebuilt. The earlier token-pair unwind mismatch and tuple-end mismatch remain open. Next: reproduce the event adapter `0x44e6af0` in a locally available, licensed ethabi dependency context and qualify its calls and cleanup against #115.
