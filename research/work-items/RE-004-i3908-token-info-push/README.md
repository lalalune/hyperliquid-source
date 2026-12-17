# RE-004 #3908 · Vec::push of the spot token record (0x3d16b90)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. The captured program was never run.

- Component: `assets` (#3908), dependency `rust-alloc`. It was allocated to the risk-p02 part list by
  address proximity only; the caller below shows the owner. Std code, so no first-party credit.
- Claim: the complete .eh_frame FDE `0x3d16b90..0x3d16bec` (92 B) compares relocation-qualified with a
  Rust 1.95.0 build of `Vec<T>::push` for a 0x158-byte `T` with drop glue: 72/92 bytes raw equal and
  72/72 equal outside the five relocation fields. All five destinations are checked in the target.
  One new window, zero raw-equal windows, zero mismatches.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

```sh
d=research/work-items/RE-004-i3908-token-info-push
python3 "$d/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$d/Cargo.toml"
python3 tools/run_tests.py --only test_token_info_push_115.py
sha256sum -c "$d/MANIFEST.sha256"
```

`verify.py` builds the packet crate twice from empty Cargo homes (opt-level 3, overflow checks, one codegen
unit, no LTO, v0 symbols, saved objects), extracts `push_token`, requires identical builds, compares it with
the target and rejects six corruptions. `--write` refreshes `body.bin` and `records.json`.
[offline.log](offline.log) is the raw output.

## Observations

- The only direct caller is `0x3c491ba` inside FDE `0x3c48b40..0x3c49212`, which loads
  "duplicate token names not allowed", "too many tokens" and "token_id already exists": spot token
  registration in the assets lane.
- The element stride is 0x158 (`imul rdi, r15, 0x158`; `mov edx, 0x158` before `memcpy`).
- Relocation fields and their checked destinations:

| Object offset | Built symbol | node #115 destination |
| ---: | --- | --- |
| 25 | `RawVec<TokenInfo>::grow_one` | GOT 0x64e60a0, RELATIVE to FDE 0x43bc830 |
| 50 | `memcpy` | GOT 0x64df508, GLOB_DAT memcpy |
| 74 | `drop_in_place::<TokenInfo>` | direct call to FDE 0x3d0a840 |
| 82 | `_Unwind_Resume` | PLT 0x63f0a50, JUMP_SLOT _Unwind_Resume |
| 88 | `core::panicking::panic_in_cleanup` | GOT 0x64df4c0, RELATIVE to FDE 0x1680cab |

## Inferences and limits

- `TokenInfo` is a stand-in with the right size and some heap-owning fields. Its real field list is not
  established here. 0x3d0a840 frees fields at +0x30, +0x50 (8-byte elements), an optional buffer at +0x68
  and walks a B-tree at +0x100, but this packet does not compare that drop function.
- The destination at offset 25 is checked to be an FDE start reached through a RELATIVE slot. That 0x43bc830
  is the `grow_one` for this element layout is not compared here.
- Next: 0x3d0a840 (drop of the token record) from the same type, once its fields are recovered.
