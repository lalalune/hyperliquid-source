# Fee-history request admission and local terminal responses

RE-011, node #115 Linux x86-64. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. On this base, the local RPC produced the same fabricated one-row fee history for zero count, missing inputs and descending percentiles. This change connects the normal request dispatcher to the admission stage that precedes a historical row read.

The [original adapter](../RE-011-evm-fee-history-115/README.md) describes the range and internal tags. The [registration packet](../RE-011-node115-fee-history-registration-binding/README.md) binds the poll to the method. The present verifier follows the typed input routes and newly joins tags 9 and 23 to their JSON-RPC code and message.

| Stage | Observed behavior |
| --- | --- |
| Positional and named inputs | The poll at 0x2d0bee0 checks the leading brace. The named decoder accepts snake_case and camelCase keys for count, newest block and reward percentiles, rejects repeated known fields, and consumes unknown values. The positional route decodes two required items and optionally a third. |
| Count | The U64 visitor uses the unsigned JSON integer directly or the radix selector at 0x29fe020 for decoded strings. Decimal and case-insensitive binary/octal/hex prefixes reach distinct digit loops. The loops skip underscores and admit an empty magnitude as zero. This is separate from the block selector grammar. |
| Block and rewards | The named block route at 0x26e9e42 relocates to the existing number-or-tag text parser. The optional rewards reader accepts null or a vector of doubles. A type error precedes even a zero count. |
| Zero | The native branch at 0x2a1fe6b constructs an empty success before percentile ordering checks or height resolution. The source reuses the existing empty response serializer. |
| Positive | Percentile validation precedes interval validation. Explicit heights skip tip lookup. Tags 23 and 9 reach the same code constructor through two tables. Distinct display arms write `invalid reward percentiles` and `invalid block range`. The code is -32602. |

The source uses the already vendored JSON decoder. It preserves request IDs and notifications in the existing envelope layer. It reproduces the native missing-positional-argument data and the two semantic diagnostics. Detailed serde conversion messages for other ill-typed inputs remain unresolved; the service returns the generic invalid-params response for those.

**Limit of this change.** Positive requests that require real EVM history still reach the pre-existing fixed latest-window fixture. Historical header/receipt storage and successful populated range responses are separate work. This PR changes only admission and terminal responses, which can be demonstrated without inventing historical rows.

From the repository root, run:

```sh
python3 -B research/work-items/RE-011-node115-fee-history-request-admission/verify.py
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib fee_history
```

The verifier uses Capstone 5.0.7, indexed FDE bounds, original instructions, ELF relocations and signed jump-table entries. Negative controls change selected instruction values and distinguish the message arms. The same request test ran on the base and changed Rust through the normal handler in-process. [Raw output](offline-log.txt). No captured code ran.
