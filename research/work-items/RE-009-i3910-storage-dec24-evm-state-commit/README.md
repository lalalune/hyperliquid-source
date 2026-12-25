# RE-009 #3910: EVM state commit 0x38c3240 (2,129 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- One complete `.eh_frame` FDE, `0x38c3240..0x38c3a91`. It is on the #3910 storage list, but is registered as `evm`:
  [RE-011-node115-evm-function-ownership](../RE-011-node115-evm-function-ownership/README.md) infers that owner from
  its caller and callees.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO.
  rustc is called directly and only std is used. No Cargo.lock, no registry crate.

## Question

[RE-009-node115-evm-lthash-commit](../RE-009-node115-evm-lthash-commit/README.md) established what the function does and
reached 2,136 B with 187 differing lines. Which source gives the exact body?

## Observations

- All 1,989 bytes outside 35 relocation fields are equal. Every call and GOT destination was read from #115, and the
  callees listed in `verify.py` are pinned to their addresses. The two 16-byte constants are the halves of Keccak-256
  of the empty string.
- Untouched accounts are dropped. A self-destructed account is removed with all its slots. Any other goes to 0x38c2a40.
- If the account it returns has no balance, nonce or code, the storage is dropped unread. Otherwise each changed slot
  is removed when its present value is zero, and written when it is not.

## Inferences from the build controls

Each choice is needed by this model; other spellings may give the same code.

- The tables are `std::collections::HashMap`. Its `next` is not `#[inline]`, so it is inlined at link time and the
  whole 0x68-byte item is copied before the end test. hashbrown 0.15.2, 0.15.4 and 0.17.2 as separate crates did not
  match in scratch builds. This says how the code was compiled, not which type name the node uses.
- The slot is bound by reference and a copy of it is moved into a closure that makes the comparison. Without the move,
  rustc's GVN pass drops the copy's storage markers, and the stack layout changes (2,152 B).
- The emptiness test takes the returned account by reference and destructures a copy.

## Limits

- `check_width(1024)` before the loop is a build device, not recovered code. It folds to nothing at link time but may
  unwind before that, so the parameter needs a cleanup and its copy survives until ThinLTO. Without it four instructions
  move. #115 presumably has some call there that also folds away; which one is not known.
- `harness/state.rs` holds stand-ins that fix offsets, drop order and unwind behaviour. The LtHash operations and the
  account writer have only signatures here. All names are inferred.
- Statics and panic Locations are listed as `unchecked_data`. Bodies are unlinked: destinations are checked, not
  placed. No gate changes.
- Unwind records are compared in
  [RE-009-i3910-storage-dec24-unwind](../RE-009-i3910-storage-dec24-unwind/README.md). For them, the
  stand-in for 0x3c27ba0 drops a boxed trait object, so that its call may unwind, and has an `impl` block of its own.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-evm-state-commit
    python3 -B $p/verify.py --self-test --rebuild        (about 40 seconds)
    python3 -m unittest tests/test_storage_i3910_dec24_evm_state_commit_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation, and checks E8/E9 destinations and the FDE extent.
`--rebuild` makes two builds under an empty `CARGO_HOME`, which stays empty, and requires identical output; the four
source controls must not match. `offline.log` is one run.
