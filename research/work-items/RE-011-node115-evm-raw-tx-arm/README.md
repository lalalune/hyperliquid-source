# RE-011: the raw EVM transaction action

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which checks does a raw EVM transaction pass between the action and the pending pool, in which order, and are
`0x2a1dd50`, `0x4fb8990` and `0x4fb7b60` the same function?

| FDE | State | Bytes | Raw equal | Relocations | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x2a1dd50..0x2a1eb71` | central | 3,617 | 3,513 | 27 | 0 |
| `0x4fb8990..0x4fb97b1` | central | 3,617 | 3,511 | 27 | 0 |
| `0x4fb7b60..0x4fb8981` | recording, most fields at +0xb70 | 3,617 | 3,511 | 27 | 0 |

**Answer.** They are one generic function. The first two are the same instance; the third is the instance for a second
state layout.

## Observed in the target

In this order:

1. The flag at state `+0x42ad` must be set, else status 0x92.
2. The user is in the deployer set of the chain configuration or is an active validator, else 0x15c.
3. The data has at most 256,000 bytes, else 0x157.
4. The transaction is decoded and its sender recovered (`0x22def80` or `0x5ae6250`, matched in
   `RE-011-node115-evm-raw-tx-recovery`). Errors here and in steps 7 and 8 are wrapped in status 0x160.
5. The recovered sender passes the account test `0x2c6f7c0`, else 0x15c.
6. The sender's entry in the map at `+0x3ff8` is created if missing. Its counter grows by one, saturating, and it takes
   the state's time. This is before the checks below, and this function does not undo it when one of them fails.
   Whether the callers do is not examined here.
7. The transaction checks:
   - types 3 (EIP-4844) and 4 (EIP-7702) are rejected
   - input of at most 0x20000 bytes, and at most 0xc000 for a contract creation
   - gas limit of at most 3,000,000, or 30,000,000 if the sender's entry has the big block flag
   - max fee per gas of at least 100,000,000 wei, and not below the priority fee
   - the chain ID, if present, equals that of the chain specification
   - gas limit not below the initial gas (`0x5be3cd0`) or the floor gas
   - nonce not below the account's and less than 8 above it
   - balance not below max fee × gas limit + value
8. The pending pool check `0x4210fa0`, on the pool at EVM state `+0x25f0` with the big block flag or `+0x2240` without.
9. Submission through `0x434daa0`.

Each copy has two direct calls: `0x2bdc55d`, `0x2c1c547`; `0x5550057`, `0x55fa459`; `0x54fa717`, `0x55fb529`.

## Source and assumptions

- `harness/src/arm.rs` is written for this packet. Function, field and type names are not in the binary; those of the
  checks follow reth and alloy.
- `src/error.rs` and `src/ext.rs` are models. Offsets, tags, sizes and used variants follow the node, the rest is
  filler. Callees are opaque and only their signatures matter. What the account test in step 5 means is not
  established here.
- Some forms were chosen because they give the node's code, and are not known to be the original text: the access list
  readers in their own module, the second test of the address count after the loop, and the separate overflow test in
  `sum`. Other source could give the same bytes.
- The type rejection, the third count passed to the initial gas function (always 0) and the constant specification
  number 11 are as in the target. The name of that specification is not established.
- `crates/` is the copy from `RE-011-node115-evm-raw-tx-recovery`: manifests for the vendored sources in place, and MIT
  stand-ins for `secp256k1` and `keccak-asm`.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 16 codegen units for the harness crate and 1 for the
dependencies. `Cargo.lock` has no registry entry. No linker runs, so the external symbols stay undefined.

```bash
python3 research/work-items/RE-011-node115-evm-raw-tx-arm/verify.py --rebuild
python3 -m unittest tests.test_evm_raw_tx_arm_115
```

## Checks and limits

- Three complete `.eh_frame` FDEs. Every byte outside relocations is equal.
- 21 operands per copy bind to as many different targets. All are checked, slots with their RELATIVE value or import
  name, and so are the four jump tables and the two calls of each copy.
- Seven negative controls are rejected for each copy.
- `tools/unwind_compare_115.py` finds the frame program, CIE, personality and exception table equal for all three
  copies. This was run once and is not part of `verify.py`.
- The code was compiled and compared, not executed. No node code was executed. The bodies of the callees are not
  compared here.
