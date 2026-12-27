# RE-011 #3922 — Required positional full flag in the two block reads

Component `evm-rpc`, standalone `EvmRpcServer`. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference source `3a2ab957b183a2955a8848616ff36a956d078d9c`. The crate is
unchanged through local main `986981989c77335840d3da2bbf6592e96b5fa525`.

The earlier [RE-012 request vectors](../RE-012-i11361-evm-read-params/)
recorded a discrepancy in this separate server. With a valid selector and
no second argument it selected the hash-only projection. The target returns
`-32602`, message `Invalid params`, data `No more params`. This change applies
the recorded behavior to the standalone server and checks the instructions
that distinguish absence from a present, mistyped argument.

## Observations from the ELF

Addresses are ELF virtual addresses. [The replay](replay.py) checks ten
unwind headers against their FDE starts and extents, then follows the
closure and handler table references of the [paired polls](../RE-011-i3922-paired-request-polls/).
It checks the four +24 slots against `R_X86_64_RELATIVE` addends.
[The log](offline.log) includes the selected bytes, disassembly and strings.

| Method | Closure | Outer poll | Selector call | Full call | Handler poll |
| --- | --- | --- | --- | --- | --- |
| `eth_getBlockByHash` | 0x2d03830 | 0x2d04540 | 0x2d047ac → 0x2d0fc60 | 0x2d047e8 → 0x2d0fff0 | 0x2a23350 |
| `eth_getBlockByNumber` | 0x2d038e0 | 0x2d058b0 | 0x2d05b37 → 0x2d10a60 | 0x2d05b5f → 0x2d0fff0 | 0x2a24880 |

1. The length-two checks at 0x2d0476d and 0x2d05b03 collapse exact `[]`
   to length zero. `[ ]` reaches the first decoder. The same cursor is passed
   to each read, at stack offsets 0xb8 and 0x58 respectively. A first result
   other than tag 3 skips the second call. The failure paths name the pairs
   `hash` / `B256` and `number` / `BlockNumberOrTag`. The second failure
   paths both reference `full` / `bool`.
2. At 0x2d1001c zero length branches to 0x2d10221. A closing bracket at
   0x2d10034 clears the remaining length and reaches the same block.
   Two overlapping eight-byte stores at offsets 6 and 0 build the 14 bytes
   `No more params`. The constructor at 0x25cd880 receives signed code
   `0xffff80a6` (−32602) and `Invalid params` from 0x6167a1. The first
   readers use the same data and constructor at 0x2d0ff04 and 0x2d10c92.
3. After the comma the stream at 0x1d6b530 calls 0x1e3e5e0. Its comparisons
   spell `true` and `false`, yielding 1 and 0. Stream tag 2 means exhaustion.
   A decoder error travels through 0x2d10d80 with its own text. Both outer
   failure paths pass payload tag 4 to 0x22d0ca0. For the downstream tag
   interpretation see [the block reply serializer](../RE-011-i3922-block-number-missing/).
4. On success the reader writes tag 3 and one bit at 0x2d101f5 and
   0x2d101fe. The polls store the bit at stack offsets 0x3b1 and 0x308,
   with frame source offsets 0x190 and 0x140. This places it at handler
   offsets 0x221 and 0x1c8. There is no third required read on this path.

## Implementation and limits

`src/evm-rpc/src/handlers.rs` validates the selector first, then requires
the second value to be a boolean before accessing the backend. A borrowed
slice retains the bytes after the comma through the second value. For
invalid types, the position counts the consumed scalar including string
escapes, or just the whitespace before a collection delimiter. The
existing error formatter supplies the JSON data. The unit test in
`src/evm-rpc/src/lib.rs` previously asserted successful omission.

The integration test `block_full_required_115.rs` selects 15 existing
vectors per method. Each group has ten whole refusal bodies and five
accepted flags (one false and four true, including surplus arguments).
The accepted vectors end at handler entry. The test checks the corresponding
transaction representation on a synthetic block. Separate precedence
and batch-position tests are inferred controls. The positions for multiline
and escaped inputs have no separate target capture in this packet.

The scope excludes invalid selector wording, named parameter wording and
floating-point or out-of-range numeric diagnostics. Those numbers still
receive the generic invalid-parameters refusal. The existing `hl-node`
reader, archive behavior, hash-array handling and dependencies are unchanged.
No full-crate, byte-match, helper closure or progress gate is claimed.

## Reproduce

From repository root, the static replay used Python 3.12.14, Capstone
5.0.7, pyelftools 0.33 and Darwin 25.6.0 arm64. It reads the ELF and
the existing vector file (SHA-256
`558b6608983fafcd1f255b294b8c4b04674f50facc442262c1b5e2bba081cf45`).
The log records 11 rejected one-bit changes to private operand copies.
The replay runs no captured code. Rust checks use the existing locked
crate graph in the default test profile and the in-memory backend.

```sh
set -eu
p=research/work-items/RE-011-i3922-required-block-full-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -IB "$p/replay.py" . | diff -u "$p/offline.log" -
cargo test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --test block_full_required_115
cargo test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --lib get_block_rejects_non_bool_full_txs_param
```

The next question is which selector errors include a byte position in
the standalone paths and which are bare parser messages in #115.

### Offline crate validation

The new test fails two of three cases on the unchanged standalone RPC
reader. With the reader change the three cases pass, as do all 219 tests
in the locked offline suite with rustc 1.95.0. [Test output](cargo.log)
retains the focused names and each suite summary. The local target
directory is abbreviated. These tests invoke the in-memory backend only.
