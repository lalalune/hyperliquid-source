# RE-011-node115-evm-rpc-identity-batch-13

Component `evm-rpc` (#3922), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT, no registry dependencies beyond
the already vendored batch 4 inputs. Can a clean-room model reproduce the `eth_estimateGas` request poll?

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| `eth_estimateGas` request poll, `evm_rpc/src/evm_rpc.rs:94` | `0x2d062f0..0x2d06f86` | 3,222 | 2,955 | 72 | 30 | padding | 0 |

Relocation-qualified, not raw-equal: only the 72 four-byte relocation fields are masked, and symbols map
one-to-one to target destinations. Both jump tables (`0x60fac8`, `0x60fad8`), the six argument literals, two
panic `Location`s and the boxed handler table `0x64455c8` (drop `0x29eadd0`, size 0x8a0, alignment 16, poll
`0x2a225c0`) are rechecked in the ELF.

Unwind `padding`: the CIE, personality, LSDA and type entries are equal and the call-frame program differs only in
trailing `DW_CFA_nop` bytes, which LLVM adds to the last FDE of an object.

## Reproduce

```bash
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-13
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed.

## Implementation

[harness.rs](harness.rs) instantiates `src/evm-rpc/src/request_poll.rs` with the three arguments, edition 2024
as in [batch 12](../RE-011-node115-evm-rpc-identity-batch-12/README.md).

- **Arguments.** `request` is 0x1e0 bytes with a 16-byte option tag as niche; `Option<BlockId>` is 40 bytes with
  the tag in byte 0; `Option<StateOverride>` is a 40-byte map whose control pointer is the niche. The last two
  are read as optional and logged with the optional flag set.
- **No extensions argument.** The closure receives the extensions clone and drops it before the inner future is
  built, so the clone, drop and free appear at the start of the poll.
- **Handler future.** Request +0, 0x660 bytes of locals live across two suspension points, block id +0x840,
  server +0x868, override +0x870, state +0x898. This is the layout found for
  [`eth_call`](../RE-011-i3922-call-request-poll/README.md).
- **Block frequencies.** The harness crate uses `-Cllvm-args=-likely-branch-weight=1250`. The extensions clone is
  compiled in the `rpc` crate at the default weight.

## Assumptions and limits

- The branch weight and the crate that owns the clone are empirical layout choices, **not** evidence of original
  build flags. Weights 360 to 1520 gave the same body. `--control` shows 250 and 1700 failing.
- Equal text is not sufficient here. With the clone inlined into the weighted crate every text byte still
  matches, but two `panic_in_cleanup` pads change places in four LSDA rows. `--control` checks that this
  variant is rejected.
- The handler body, decoders, encoder and drops are boundaries: destinations are checked, bodies are not
  compared. Which original locals fill the 0x660 bytes is unknown.
- No gate change.
