# RE-001 / #11361 / #3929: fileSnapshot returns JSON null, including refused writes

Component: info-api. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static observation and control-flow interpretation; no captured code executed.
Authored Python and documentation: MIT. No Rust implementation or equivalence claim.

Base checkout: `a5710e8e67eca68be4d1ed8f93748949a613d544`.
Fetched origin/main: `55710c1d70090f32f07ae1040f0c28e1297a34e4`.
The relevant service, request definition, batch-11 and query-map evidence are unchanged
between these revisions. The HTTP source diff only changes delegatorSummary handling;
its fileSnapshot placeholder remains. No prior work was changed.

## New result

The `fileSnapshot` normal reply is HTTP **200**, body **`null`** (four bytes),
including the path that refuses to write because the caller is not localhost.
This resolves the explicitly open reply-encoding question in
`RE-015-node115-info-api-identity-batch-11/README.md`. A refusal here is a skipped
side effect, not a 403, not a 500, and not an object containing type or height.
This statement concerns a parsed request reaching the service; it does not cover
JSON extraction failures, request limits, allocation failures or panics.

The evidence chain, using original ELF VAs:

| Link | Observed instruction/data |
| --- | --- |
| Request arm | Table `0x600060` entry zero points to `0x2973998` |
| Refusal | `0x2976b5d` jumps to `0x2975730` after the log call |
| Completed local query | `0x2973f78` branches to `0x2975716`, which drops the future then falls into `0x2975730` |
| Common reply | `0x2975785` sets r13d = 2; `0x2975c0c` stores r13 at the response base |
| Response dispatch | `0x2f00c42` subtracts 2 from the tag; table `0x642598` entry zero points to `0x2f010d1` |
| Writer | `0x2f010d4` calls `0x2efb430`, with no request payload argument |
| Body | `0x2efb454` stores little-endian `6e 75 6c 6c`; `0x2efb64d` stores its buffer pointer and `0x2efb651` stores length 4 |
| Status | `0x2efb660` stores 0xc8 = 200 at output +0x88 |
| Media type | `0x2efb4ed` references `application/json` at `0x453040`, length 16 at `0x2efb4fc` |

No response tag is assumed to equal a request discriminant: tag 2 and the
subtract-2 mapping are independently checked. The routine previously labelled
master serializer also constructs an HTTP response; this packet uses the neutral
name response dispatch. It does not infer a header name from the media-type literal alone.

## Handler and refusal semantics

The peer check at `0x29739b7` selects IPv4 or IPv6. IPv4 compares all four bytes
against `7f 00 00 01` at `0x2976aaf`; IPv6 compares all 16 bytes to `::1` at
`0x453120`. Thus 127.0.0.2 and IPv4-mapped ::ffff:127.0.0.1 take the skip path.
These are static consequences, not executed requests.
The log formatting blob begins at `0x43596f`; its leading format byte is 0x45,
and the literal text starts at `0x435970`. It says
“not writing snapshot to file because request was not from localhost: ”.

Only after passing the peer check does `0x29739f3` compare the path byte length
against 101: unsigned values below 101 continue, so 100 is accepted and 101 is
rejected. The rejection sets error tag 344 at `0x2973a5e`. That is an internal
error tag, **not an HTTP status**; its wire error response is outside this packet.
Non-local requests bypass that length check and receive the normal null response.

The admitted query is constructed through `0x297ca50`; the service installs
vtable `0x6443030`. Its relocated poll slot (+24) is `0x297dfe0`, which in turn
installs vtable `0x6442700`, relocated poll `0x29799d0`. The latter calls
`0x29d2110`, whose direct branch at `0x29d21b4` reaches `0x2a41780`.
That closure calls `0x273bd20` at `0x2a4198d` and `0x2a41a5f`.
This confirms the existing query-map chain against the ELF and its relocations.

At `0x273bd20`, r8d selects whether to obtain height from state +0x28.
A niche comparison separates referrerStates from the L4 request. The referrer
branch reads state +0x14e0 and chooses helper `0x26a4290` with height or
`0x26a4970` without height. The L4 branch forwards the two booleans from request
+0x18/+0x19 and switches at +0x1a between `0x22b7d50` (details) and
`0x22b6cd0` (no details). These identify the dispatch and state offsets, not full
file formats or complete filesystem/error behavior of the downstream helpers.

## Wire request

The request serializer at `0x273bf30`, fileSnapshot arm `0x273bf6f`, emits the
four fields `type: "fileSnapshot"`, `request`, `outPath`, and
`includeHeightInOutput`. The nested serializer `0x273f3b0` emits:

- `referrerStates`: only `type`.
- `l4Snapshots`: `type`, `includeUsers`, `includeTriggerOrders`, with conditional
  `coin` and `includeL4Details` fields. The latter two have explicit skip branches
  at `0x273f5ed` and `0x273f60e`.

The typed request in `src/hl-node/src/info_request.rs` and the prior
`RE-005-info-request-value-115` packet supply broader reader/value evidence.
This increment rechecks serializer instructions and literals; it does not claim
new reader-default, duplicate-field, malformed-JSON or unknown-field results.
The request wire type must not be confused with the null HTTP reply or the data
written to the requested file.

## Reproduce and checks

From repository root, with Python, Capstone and pyelftools installed:

```sh
python3 research/work-items/RE-001-i11361-w24-filesnapshot-null-response/replay.py
(cd research/work-items/RE-001-i11361-w24-filesnapshot-null-response && sha256sum -c MANIFEST.sha256)
```

Default replay is read-only. It hashes the target, reads ELF sections and
R_X86_64_RELATIVE addends, decodes 19 bounded instruction windows in x86-64 mode,
checks 11 actual `.eh_frame` FDE ranges and their full hashes, and compares the
results against measurements.json and raw-disassembly.txt. Windows are not
claimed as function boundaries. No normalization masks. Ten single-byte anchor
mutations are rejected in memory; these are byte-integrity controls, not execution
or behavior tests. `--record` was used only to author the initial frozen records.
Tool versions and instruction counts are in measurements.json; exact environment
and repository-check results are in checks.txt. No build was needed.

`make doctor`, `make verify` and `make reproduce` passed. Verbose logs are under
ignored work/w24-{doctor,verify,reproduce}.log as requested. Doctor reports Ghidra
unavailable; this work uses binutils, Capstone and pyelftools. An initial replay
recording failed because the log blob starts with a format byte; checking the
literal at +1 corrected the address. That failed attempt generated no frozen
record and did not run target code. Full suite/catalogue checks remain with the
coordinator per assignment.

## Limits and next work

This resolves the normal reply and refusal response, not all of issue #11361.
No real requests, file snapshot writes, target emulation, live services or network
execution were performed. Filesystem success/failure handling, complete snapshot
file schema, the long-path error's HTTP encoding, and synchronized-state operation
remain unvalidated. No component gate or whole-function source identity is claimed.
The next bounded integration is replacing the placeholder/403 response using this
null/200 evidence while separately deciding how the reconstructed node supports
or disables the file-writing side effect. Shared source is deliberately untouched.
