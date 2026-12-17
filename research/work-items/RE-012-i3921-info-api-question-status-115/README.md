# RE-012 / #3921 · Settlement question status

Info API Slice C, bx_wcpz3wf6_agent-1. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6148ef803a. All addresses are ELF VAs. This packet and its
fp-info-api entry resolve the unmatched enum left by
[the outcome packet](../RE-012-i3921-info-api-outcome-meta-115/README.md).

## Observations

The constructor calls the settlement serializer at 0x2ef4fbf. The
question path goes through the following calls and final tail jump.
The verifier checks all five edges against the enclosing FDEs.

| Site | Destination | Role inferred from the keys and surrounding code |
| --- | --- | --- |
| 0x2ef4fbf | 0x2f16720 | settlement |
| 0x2f167ee | 0x2ec9fe0 | optional question entry |
| 0x2eca0bd | 0x2f16fa0 | linked question |
| 0x2f16feb | 0x2ec66b0 | question field |
| 0x2ec676a | 0x2f162c0 | status |

At 0x2f162c7 the serializer compares a 32-bit tag against 1.
Equality selects `settled` (7 bytes), otherwise `active` (6).
Each branch writes the opening brace and quote. Both share the call
to 0x2ecabd0 for escaped contents, append closing quote and colon,
load the word at +8 for the unsigned writer at 0x2ee1ee0 and append
the closing brace. Seven capacity paths call 0x2ef3770. The optional
entry checks 2 separately before calling the linked question.
The two valid status tags and C-layout Rust enum are a reconstruction.

## Evidence

One complete FDE, 0x2f162c0..0x2f16494, 468 bytes, 424 raw-equal,
44 raw differences, zero differences outside 11 ELF fields.
The prior derived candidate was 873 bytes. Using one call for the
quoted string gave 304 bytes. Splitting the quotes from escaped
contents reproduced the shared tail. The unlinked object provides
two PC32 rodata references and nine PLT32 calls, all four bytes
with addend -4. The verifier checks the entire literal sections,
a bijection over five destinations and every operand. No jump table
or placement. The equal-length `pending` build preserves the entire
instruction section but fails the literal check. Four corruption
controls cover the tag comparison, key displacement and two calls.

Run from repository root with the locked dependencies and pyelftools.

```sh
d=research/work-items/RE-012-i3921-info-api-question-status-115
CARGO_TARGET_DIR=work/c3921/tests cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
python3 "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

See offline.log and records.json for versions, commands, full
object bytes, raw offsets, FDE and bindings. Two independent builds
must reproduce those bytes and relocations. The helper roles have
independent evidence in RE-002-node115-json-string-writers-link,
RE-002-node115-json-vec-integers-link and RE-002-node115-sort-reverse-link.
Only the caller is credited. In this build the integer and reserve
helpers measure 137 and 127 bytes against 434 and 142 in the node.
Helper identity, error paths, unwinding and whole-component coverage
remain open. No captured execution or gate change. Next check the
outer optional settlement destructor on the same response path.
