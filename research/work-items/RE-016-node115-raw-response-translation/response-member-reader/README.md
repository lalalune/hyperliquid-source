# RE-011 #3922 • forwarded response object keys and value entry

Component evm-rpc, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 584fa6ac0fb4dc324a6a0b298c6fca99b8dc65c5 required an already decoded
response. The new member.rs in src/node115-raw-response-translation reads
from the initial byte or resumes immediately after a successful value.
It leaves the parent postdecoder interface unchanged.

## Reproduce

From repository root on Linux x86-64 with the logged Rust, Python and
Capstone versions. The offline commands execute only rebuilt source.

```sh
python3 -B research/work-items/RE-016-node115-raw-response-translation/response-member-reader/check.py
c=src/node115-raw-response-translation
cargo test --locked --offline --manifest-path "$c/Cargo.toml"
cargo test --locked --offline --release --manifest-path "$c/Cargo.toml"
cargo clippy --locked --offline --all-targets --manifest-path "$c/Cargo.toml" -- -D warnings
```

## Evidence

Change types: non-ui

Test results: offline.log records 4,333 comparisons with zero mismatches and 12 passing tests in each profile. Clippy passed. No prior raw member entry existed in this crate.

Proof of change: Indexed ELF VA 0x1700bd0 initializes cursor zero and the two bytes at +72 to 0 and 128, then calls 0x1707010. With this initial budget the opening brace advances the cursor and leaves depth 127. EOF after leading whitespace constructs code 5. Other initial tokens reach 0x17006b0, where the new reader stops. The first-key flag at stack +176 is set once. The loop at 0x170715b passes the same state to 0x17053a0 after each completed 64-byte entry.

| Lookahead condition | Observed result |
| --- | --- |
| EOF before next key or colon | 3 |
| Closing brace before comma | End with brace unconsumed |
| Missing comma on later member | 8 |
| EOF after comma | 5 |
| Closing brace after comma | 21 |
| Other nonquote in key position | 17 |
| Noncolon after successful key | 6 |

At 0x1707193 the caller stores the cursor past the quote and clears
scratch length. RELATIVE slot 0x64e08f8 reaches 0x5c56b60. This binds the
existing RE-014 strict byte scanner. The distinct text validator at
0x5c572b0 would change raw high-byte cases. Tag 2 branches to the error
path before the colon check. Borrowed keys receive tag 13. Scratch
keys get separate storage and tag 12. Rust uses Cow to express this
distinction. The colon store at 0x17072c3 advances exactly one byte
before the value call at 0x17072d2. Syntax positions use the clamped
peek from the sibling trailing-position packet, including EOF.

Runtime logs: offline.log gives full FDE hashes, selected instructions, scanner and position verifier summaries, probe command and mutation counts. The oracle reads masks, delimiters, tags and error literals directly from the target. Three whitespace prefixes at five stages each exercise EOF and 256 next bytes. Additional cases cover 222 raw bytes and 256 Unicode escapes. Mutating codes 21 and 8 breaks 3 and 750 comparisons respectively. Changing borrowed ownership breaks 231. A shifted scanner slot fails resolution.

## Limits

The RE-002 JSON container lookahead and RE-001 JsonRpcResult dispatch
packets already cover shared code and caller observations. This adds
independent Rust integration. No new compiled window, masks or gate.
String failures expose only scanner code and cursor. Allocation failures,
general depth handling, error cleanup, object completion and alternative
selection remain open. Next trace value tag 22 and successful payloads
from 0x17061f0 into the member collector.
