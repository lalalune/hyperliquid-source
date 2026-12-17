# RE-010 · SystemSpotSend unwind release on node #115

Action-dispatch, issue #3924. Linux x86-64 ELF, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `694c076891`. All addresses are linked VAs with exclusive
ends. The comparison covers one FDE shared by two upper-half handlers.

## Evidence

Change types: non-ui

Proof of change: Both arm-57 handlers (recording 0x5868ec0, timed
0x5869130) read the result word at rsp+16 at handler offset +0x16a.
On 0x1a2 the ordinary path conditionally frees the allocation via the GOT
slot 0x64df4a0. On unwind, +0x24b addresses the same result and +0x250
calls 0x5946430. The [mapped inventory](../RE-010-node115-action-dispatch-mapped-inventory/inventory.tsv)
identifies the handlers. The shared release was previously unregistered.

At 0x5946430..0x5946451, a word other than 0x1a2 tail-branches with
the original pointer to 0x5951270. Timed and recording callers also
call this error destructor at 0x5863fb1 and 0x5867210. On 0x1a2 the
selector loads capacity from +8. It returns for zero, otherwise passing
the pointer at +16, the unscaled capacity and flags zero to the allocator.
The [Rust probe](release.rs) models this as Result<Vec<u8>, ActionError>.
String or another equivalent byte allocation remains possible.

Test results: Two fresh offline links with separate empty Cargo homes
produce identical release selectors and bindings. The 33-byte symbol
matches 28 raw bytes and 25/25 bytes outside the two four-byte fields.
The comparison rejects one low-bit change at every target byte, the
other error destructor at 0x5630000 and the adjacent GOT slot.

Runtime logs: [Replay](offline.log), [unmodified linked bytes](rebuilt.hex)
and [raw comparison](records.json) include hashes, differing offsets,
commands and relocation records. No probe or captured binary was run
for the comparison. The Rust unit test checks only the local layout.

## Operand evidence

* +7 is JNE rel32 in both bodies. The linked R_X86_64_PLT32 field resolves
  to the ActionError Drop symbol by both S+A+4 and branch decoding.
  Its target counterpart resolves to the error FDE above.
* +28 is FF 25 with a RIP-relative slot in both bodies. The link's
  R_X86_64_GOTPCREL names _rjem_sdallocx with addend -4. Both slots must
  be inside .got with a unique R_X86_64_RELATIVE record pointing to the
  named rebuild function or to 0x635de30 in the node. That 165-byte
  target hash is pinned to [the jemalloc comparison](../RE-002-node115-jemalloc-source-link/linked-comparison.json)
  row node115-native-w3-tls-0320. Neither allocator body earns credit.

Node #115 has no .rela.text. Instruction forms and decoded destinations
establish the target field kinds available after linking. Original static
relocation names are unknown. No placement, operand substitution or
masking of different callees is used.

## Reproduce from repository root

Python 3.12, pyelftools 0.33, GNU readelf 2.42, rustc 1.95.0 (59807616e)
and the native C build tools for the vendored jemalloc source on Linux
x86-64. The verifier uses the locked local paths and disables linker
relaxation to retain the indirect allocator edge.

```sh
p=research/work-items/RE-010-node115-dispatch-high-spot-send-drop
python3 "$p/verify.py"
python3 -m unittest tests/test_action_dispatch_high_spot_send_drop_115.py
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/spot-test" cargo +1.95.0 test --manifest-path "$p/Cargo.toml" --offline --locked
```

The error destructor is an opaque ABI boundary. The two 611-byte handler
bodies, their exception tables and full component identity remain open.
Next compare their account lookup and lazy default selection blocks.
