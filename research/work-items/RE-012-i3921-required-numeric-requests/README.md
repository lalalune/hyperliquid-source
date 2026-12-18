# RE-012 #3921 · Numeric fields of six #115 info requests

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

After #11546, `extract_top_level_u64_field` rejects fractions but six
`InfoApiServer` branches still turned missing and ill-typed fields into zero.
They also narrowed parsed requests to the low 32 bits. With a snapshot entry
at token 7, token 4294967303 exposed the same annotation.

## Evidence

`check.py` joins two existing independent observations. The names and sites
come from [the logical value profile](../RE-005-info-request-value-115/)
and the required members from [the request reader](../RE-012-i3929-info-request-body/).
The checker reads all six relative calls in the ELF and follows each to a
known serializer. The payload load at 0x26ebd7f reads a dword for marginTable.id.
The loads at 0x26eb0cf and 0x26eb28f read a qword for borrowLendReserveState.token,
tokenAnnotation.token, aqav2InterestHistory.token, settledOutcome.outcome and
settledQuestion.question. The five payloads retain all 64 bits. Their original
Rust spelling is unknown.

For each of the same fields the reader references the missing-field template
at 0x4325c4. The data-error response loads 422 at 0x2f07444. The existing
request reader check additionally verifies the text, error mapping and
jump table. The change applies those data errors to the six standalone
handler branches. For valid keys above u32::MAX the local u32 snapshot
cannot contain a matching row, so dispatch now uses the existing absent-row
response. That is a local storage constraint. Native storage and lookup
behavior for every key remain unknown.

## Limits and offline reproduction

This covers required unsigned fields in JSON objects. It does not establish a
general JSON parser, duplicate-key handling, arbitrary syntax-error precedence,
or complete handler equivalence. Syntax versus data errors for malformed
bodies remain the responsibility of the typed HTTP request reader.
No captured code was executed. No comparison credit or gate change.

Run the commands below at repository root with Rust 1.95.0. The log includes
the original two regression failures, fresh checks and all test summaries.
The 55-variant fixtures now include zero-valued numeric fields explicitly.

~~~sh
python3 -B research/work-items/RE-012-i3929-info-request-body/check.py
python3 -B research/work-items/RE-012-i3921-required-numeric-requests/check.py
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml --release
~~~
