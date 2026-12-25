# RE-011 · EVM state account store at 0x38c2a40 (partial source model)

Node #115, Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Function [0x38c2a40, 0x38c2df9), 953 bytes, component evm (issue #3918). **Partial: no window is registered.**
The model has the same 226 instructions in the same order, but it is 959 bytes, so it is not a same-extent candidate.

## Reproduce

From the repository root with rustc 1.95.0, Python 3, pyelftools and capstone:

```sh
python3 -B research/work-items/RE-011-node115-evm-account-put-model/compare.py work/apm > work/apm.log
diff research/work-items/RE-011-node115-evm-account-put-model/offline.log work/apm.log
(cd research/work-items/RE-011-node115-evm-account-put-model && sha256sum -c MANIFEST.sha256)
```

The script builds [model.rs](model.rs) with ThinLTO, 16 codegen units and unresolved externals (the binary is never run).
`RUSTC_BOOTSTRAP=1` is needed only for `core::intrinsics::abort`, the `ud2` of the `Arc::clone` overflow check.
Two builds gave the same bytes; [offline.log](offline.log) is the output of one.

## Observed in #115

* Arguments: sret output (rdi), state (rsi), 20-byte address (rdx), account by pointer (rcx): balance +0x00,
  code hash +0x20, nonce +0x40, `Option<Arc<code>>` +0x48. The output is 72 bytes: balance, code hash, nonce.
* Code with length 0 (`[arc+0x50] == 0`) is dropped (Arc `drop_slow` through GOT slot 0x64e4fa8).
* If code is present and the hash equals KECCAK_EMPTY (`c5d24601...5d85a470`, read from 0x4537f0/0x452020) or zero,
  the hash comes from a `OnceLock` in the code object (value +0x58, state +0x78, `OnceLock::initialize` at 0x4350478).
  Otherwise a zero hash becomes KECCAK_EMPTY (copy at 0x4585a0/0x4585b0).
* With code: key from 0x3d48680 (table at state+0x928), read through `DBCommon::get_pinned` 0x3d5e960 on the handle
  at `[[state+0x940]+0x40]`, result dropped unread (error string via sdallocx, pinnable slice destroy), then
  0x3c28a90 (bytecode LtHash replacement, table state+0x908) with a cloned Arc passed by reference.
* Then, if balance and nonce are zero and the hash is KECCAK_EMPTY: 0x3c27ba0 (remove account) and 0x3c27d10
  (remove the slots under the 20-byte address prefix, table state+0x1210, length 20 passed as an argument).
  Otherwise 0x3c28d80 (account replacement) with the output. The call to 0x3c28d80 at 0x38c2cfb is named in
  [RE-009-i3923-abci-lthash-entry-link](../RE-009-i3923-abci-lthash-entry-link/README.md).
* LSDA: 11 call-site rows with three separate terminate pads (0x38c2d84, 0x38c2da1, 0x38c2df3).

## Source shape (inferred)

`normalize(info) -> (Account, Option<code>)` inlined, a held `&acct.code_hash`, the clone and replacement in a
small inlined helper (this gives the separate terminate pad for the cleanup of the clone), and the emptiness test as
`(balance == 0) & (nonce == 0) && hash == KECCAK_EMPTY` evaluated on a copy of the hash. `other_batch` is a
harness device: a second caller of the slot removal so that its length argument is not constant-folded.
Names and layouts of the state, table, database and code types are models, not recovered types.

## Result

206 of 226 instructions agree in mnemonic and operands with numeric values masked (this masks stack offsets
and displacements); 214 have the same encoded length. The remaining difference is stack-slot placement: the
model frame is 0x98 against 0xa8, the code `Option` shares the inner slot at rsp+8, and two 32-byte locals
land above rsp+0x7f (disp32 instead of disp8), which accounts for the 6 extra bytes.
Variants tried and rejected (sizes in bytes, not logged here): plain `filter` + `match` 823-854, `let mut info` 871,
struct `==` against an EMPTY constant 912, `&&` orders 943-950, a store helper taking the code by value 963,
codegen units 1-32, opt-level 3 and thin-local LTO (no change), fat LTO 943-950. Not matched; no gate change.
