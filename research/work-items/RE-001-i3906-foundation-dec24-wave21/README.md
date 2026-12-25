# RE-001 / #3906: foundation, wave 21: request for the active index

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The rebuilt
function has the size of the whole FDE and equals it in all bytes outside its operands.

| Node function | Bytes | Raw-equal | Operands |
| --- | ---: | ---: | ---: |
| `0x15880c0` | 1,146 | 1,037 | 28 |

## What it does

Arguments: the chain byte and the name of a staging directory. RE-012-i3927-time-lock-release-io describes the caller,
the monitor at `0x5a35f50`.

1. The address is `<server>/<directory>/active`. The server is the optional string at +0x130 of the lazy settings
   `0x64f0210`, or the default of the chain (`dummy-url` for chains 0 and 1).
2. `0x1535930` prepares a curl request without a body, an output file or a connect timeout.
3. `0x1535e50` runs it under the name `latest_remote_index_<directory>` and returns the text. Retries are in there.
4. The text is parsed as a decimal `u64`. The text is not trimmed, so a trailing newline is an error.

The server lookup and the request helper have the source of RE-012-i3912-signed-indexed-download, which matches four
sibling functions. The curl module is `src/node115-base/src/curl.rs`.

## What the source form decides

| Form | Bytes | Frame |
| --- | ---: | ---: |
| request passed directly to the call that runs it, index bound before it is returned | 1,146 | 0xe8, equal |
| request bound with `let` first | 1,130 | 0xc8 |
| the parse as the last expression, `Ok(text.parse::<u64>()?)` (request bound with `let`) | 1,142 | 0xc8 |
| the name bound with `let` first (request bound with `let`) | 1,187 | 0xe8 |

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. Dependencies come from `src/`.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- Each operand is resolved in the node. The table of default servers is compared text by text.
- One operand is not proven: `0x1535e50` has 192 bytes in the node, its counterpart here has 72. That function has its own
  exact match in RE-001-node115-foundation-curl-output.

Names of functions and types are inferred; the texts are the node's. The settings type is a stand-in with the right offset
for the one field that is read. No component gate changes. `offline.log` is the output of
`python3 -B verify.py --rebuild --self-test`.
