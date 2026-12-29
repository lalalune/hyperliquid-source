# RE-010 — EIP-1559 tx field dispatch at `0x22dc660`

**0/798 differing bytes** on Linux x86-64 node #115 after placing 1 text `PC32` relocation (plus 19 `.rodata` jump-table `PC32` entries and 1 `.eh_frame` `PC32` entry in memory).
The raw rustc function differs in 4 bytes. The `.rodata` jump table at `0x5e96b0` matches with **0/76 differing bytes** across all 19 length slots (`2..=20`).
The [offline log](offline.log) records 8 passing Rust unit tests and two
rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE at `.eh_frame+0x52d54`
(`.eh_frame_hdr+0x21a7c`) covers `[0x22dc660, 0x22dc97e)` (798 bytes)
under the `zR` CIE with no LSDA. The object has matching CIE and FDE
instructions and no `.gcc_except_table` in the target codegen unit.

Only [`target_fn`](src/main.rs) and its jump table(s) are claimed byte-exact.
Rust enum/variant names and the opaque return alternative remain inferred.

## Behavior and evidence

- Accepts `input: &[u8]` (pointer in `RSI`, byte length in `RDX`) and writes the
  two-byte `Parsed(Field)` result `(tag=9, field_code)` to the output slot in `RDI`
  (copied to `RAX`).
- Checks unsigned `(len - 2) <= 18` (`len` in `2..=20`);
  lengths outside that range branch straight to `+0x315` returning `Parsed(Field::Ignore)` (`(9, 9)`).
- Length 5 uses a 3-way first-byte split (`'i'` -> `input`, `'v'` -> `value`, `'n'` -> `nonce`, sharing the final `'e'` check for `nonce`/`value`); `gas` aliases `gasLimit` (code 2).

| Code | Inferred variant | Accepted key(s) | Result bytes `(+0, +1)` |
| --- | --- | --- | --- |
| 0 | `ChainId` | `chainId` | `(9, 0)` |
| 1 | `Nonce` | `nonce` | `(9, 1)` |
| 2 | `GasLimit` | `gasLimit`, `gas` | `(9, 2)` |
| 3 | `MaxFeePerGas` | `maxFeePerGas` | `(9, 3)` |
| 4 | `MaxPriorityFeePerGas` | `maxPriorityFeePerGas` | `(9, 4)` |
| 5 | `To` | `to` | `(9, 5)` |
| 6 | `Value` | `value` | `(9, 6)` |
| 7 | `AccessList` | `accessList` | `(9, 7)` |
| 8 | `Input` | `input` | `(9, 8)` |
| 9 | `Ignore` | default / mismatch (`+0x315`) | `(9, 9)` |

Total: 10 accepted field/alias names across 9 variants plus default `Ignore`.

## Verification summary

| Artifact | SHA-256 |
| --- | --- |
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x22dc660, 0x22dc97e)` | `49ac313fe1fc3336e206bae38dea9b1ce01dc06c27c454b8d8232bc0cdb0f37d` |
| Raw rustc `.text.target_fn` | `d70a0f00aa70f3555ab212db14c7e3d7bf92b34341a595afb3dfb843b5b6efaa` |
| Placed `.text.target_fn` (0/798 diff) | `49ac313fe1fc3336e206bae38dea9b1ce01dc06c27c454b8d8232bc0cdb0f37d` |
| Jump table `0x5e96b0` (0/76 diff) | `89a2815a085ec902e2fb5e109a3c4ba22e6f59281d534029924f19eb2999d9ee` |

## Offline reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`,
no `layout.py`, no inline asm, no custom LLVM flags):

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
