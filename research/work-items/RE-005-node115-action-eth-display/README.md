# RE-005 · Ethereum errors inside action error 352

The component is `action-wire`. Linux x86-64 node #115 at
`artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Question and bounds

What follows the 21 simple literal arms of Ethereum Display reached from
the [action formatter](../RE-005-node115-action-error-arguments/README.md)?
Tag 352 calls through 0x44dbf20 with the record at +16. The Rust
[renderer](../../../src/action-wire/src/error_display/record/ethereum.rs)
works from this field. All offsets below are relative to the nested
record unless a different base is given.

[tables.tsv](tables.tsv) records 114 rel32 targets. The verifier checks
the containing FDE of every destination and follows the transaction and
pool edges through slots 0x64ec258 and 0x64ec260.

| Function | Table | Observed selection |
| --- | --- | --- |
| 0x5bd7df0 | 0x940e64 | 37 outer arms via byte +0 |
| 0x5bd7df0 | 0x940ef8 | 5 signing errors via byte +1 for arm 18 |
| 0x5bd8670 | 0x940f0c | 14 pool destinations for arm 3, biased by 38 |
| 0x5bd8880 | 0x940f44 | 38 transaction errors at +16 for arm 15 and the pool niche |
| 0x5bdb0c0 | 0x9418c0 | 20 EVM halt reasons inside transaction variant 23 |

The 37-entry boundary coincides with the start of the second table.
Continuing until a destination falls outside the FDE incorrectly admits
entries in that second table. Pool words below 38 select entry 11,
which forwards the original word to the transaction table. Synthetic
word 49 would reach that same entry and request an invalid transaction
index. The bounded API rejects 49. EVM halt reasons use a high-bit
niche for the inline discriminant. A nonnegative String capacity selects
reason 10, which escapes the argument using Debug.

## Argument observations

- 0x143de20 formats the two 40-byte block selectors at +8 and +48.
  A block hash uses +2 for its 32 bytes and +1 for a three-state
  canonicality flag. A numbered block uses tag +8 and value +16.
- Timeout arms 26 and 32 display seconds and nanoseconds through
  0x16892a0. Arm 32 also has a 32-byte transaction hash at +1.
  Arm 17 takes a 20-byte address at +1. Arm 34 displays two indices
  at +8 and +16 followed by the string slice at +56.
- Transaction variant 5 displays two unsigned 256-bit little-endian
  values in reverse field order. The first displayed value is at
  transaction +40. Pool variant 45 uses u128 values at +16 and +32.
  Values above u64 and both all-ones limits are included.
- Outer variant 36 and transaction 37 or pool 51 delegate to an object
  and vtable pair. The trace uses a synthetic vtable with u64 Display
  0x1689420 at +0x20 and an object holding 42. The public
  `render_record_with_display` callback receives the two opaque keys.
  No captured class, pointer or vtable is invoked by Rust. Without a
  supplied result those cases return None.

## Reverted transaction

Variant 22 calls 0x5bd84e0 through 0x64ec268. A zero presence word
emits only the base message. The other arm sends a borrowed slice to
0x5bd9010. A 36-byte lower bound precedes selector checks. The
0x4e487b71 case prints a panic reason and a hexadecimal code with at
least two digits. The 0x08c379a0 case reads an offset relative to the
selector end, then a length. The word reader at 0x5bd9750 requires
24 leading zero bytes. Empty typed text prints `<empty>`. Malformed
UTF-8 in a decoded string contains a replacement character. The plain
input path instead omits the suffix on invalid UTF-8. [reverts.tsv](reverts.tsv)
contains 36 cases, including unavailable data, short lengths, a 65-bit
offset, an oversized length, payload padding and trailing input.

## Evidence

Change types: non-ui

Proof of change: [cases.tsv](cases.tsv) records 231 synthetic 112-byte
inputs and the observed writer bytes. The [Rust tests](../../../src/action-wire/tests/errors.rs)
compare those outputs and all 36 reverts and reject missing slices,
out-of-domain selectors, truncated records and invalid nanoseconds.
The first packet's 550 cases still run unchanged.

The [offline verifier](verify.py) uses the previous formatter model with
a local instruction adapter. Initial trials stopped at unhandled PINSRW
instructions, a false division overflow at 0x1686a29 and an attempted
read through address 1 for an empty slice. The adapter checks the exact
instruction bytes, handles just the observed insertions, byte division
of AX with remainder in AH, the high-byte read and the two vector
instructions validating ABI words. Zero-length reads consume no memory.
The model supplies bcmp, allocation, memory copies, write_str and
write_char and selects the initialized scalar hex path. The shared
interpreter is unchanged. The captured executable is never launched.

Test results: [Validation output](validation.txt) contains the model,
locked Rust test and Clippy logs. Reproduce on Linux x86-64 with Python
3.14 and Rust 1.95.0.

```sh
d=research/work-items/RE-005-node115-action-eth-display
python3 -B "$d/verify.py"
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml --test errors
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [Offline tests](validation.txt) cover the observed default
formatting paths. Unsupported formatting flags, writer failures,
arbitrary dynamic objects, exhaustive malformed ABI behavior and full
machine-code identity remain open. The current adapter cannot model
every decimal formatting path or all large panic codes. No gate change
is requested.
