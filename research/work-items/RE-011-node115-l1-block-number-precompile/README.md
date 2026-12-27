# RE-011 #3918 · evm · read precompile 0x0809 (L1 block number) identity

- Component ID: `evm` (acceptance issue 3918; `identity` gate stays open)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: none; the Rust is authored from the disassembly in `offline.log`
- Claim status: observation (byte comparison) for one complete FDE; inference for names and types
- Scope included: FDE `0x38e3b40..0x38e3ced` (429 B), the callback the read-precompile
  table record at `0x646e638` points to (R_X86_64_RELATIVE), with its 11 relocation fields
- Scope excluded: the other 20 read callbacks, the read dispatcher, the jemalloc and bytes
  callees themselves, and every other `evm` function

## Reproduce

From the repository root with `work/` present (no crates.io cache is needed):

```sh
p=research/work-items/RE-011-node115-l1-block-number-precompile
m=src/node115-l1-block-number-precompile/Cargo.toml
sha256sum -c $p/MANIFEST.sha256
python3 $p/replay.py
cargo test --manifest-path $m --offline --locked --release
cargo fmt --manifest-path $m --check
cargo clippy --manifest-path $m --offline --locked --all-targets -- -D warnings
```

`replay.py` reads the pinned ELF only (no execution, no emulation). It checks the FDE,
the table record relocation, every GOT slot RELATIVE addend, both bytes vtables
drop entries at +0x20, and that every code destination is an FDE start. It then builds
the crate twice with `cargo rustc --release --offline --locked` (`-C save-temps`, rustc
1.95.0, opt-level=3, overflow-checks, codegen-units=1, thin LTO, jemalloc global
allocator) and extracts the one `15l1_block_number17h` text section from the LTO object.
`offline.log` is its complete output; `tests.log` is the crate test output.

## Evidence (observations)

ELF virtual addresses; .text file offset is VA - 0x1000.

- Admission: `cmp rcx,0x7d0; ja oog` (input length <= 2000), then
  `rcx + (rcx<<5) + 0x3e8 <= r8` (1000 + 33 * len <= gas limit). Failure writes
  `0x8000000000000001` at `[rdi+8]` and zero at `[rdi]`, then returns `rdi`.
- Value: `mov rax,[rsi+0x30]; mov rbp,[rax+0x28]`, a `bswap` into the low word of a
  32-byte big-endian ABI word allocated with `_rjem_malloc(0x20)`.
- The output points to the first allocation. The second holds the offset
  word 32 and is freed at \`0x38e3bf9\`. The [success path and allocation
  probe](../RE-002-node115-local23-derive-more-proof/README.md) correct the
  earlier description of a copy into that second buffer. The pointer parity
  selects the odd or even promotable vtable. If the gas charge
  \`1000 + 33 * (len + 32)\` exceeds the limit, the function drops the bytes
  and returns the same out-of-gas word.
- Relocations (all GOTPCREL unless noted), body offset -> GOT slot -> addend:
  +0x6c and +0x83 -> 0x64df480 -> 0x6355830 _rjem_malloc;
  +0xbb and +0x1a1 -> 0x64df4a0 -> 0x635de30 _rjem_sdallocx;
  +0xcc -> 0x64df8c8 -> 0x64040c0 PROMOTABLE_ODD_VTABLE;
  +0xd4 -> 0x64df8c0 -> 0x64040e8 PROMOTABLE_EVEN_VTABLE;
  +0x122 -> 0x64e1ad0 -> 0x161c4c0 promotable_even_drop;
  +0x15a -> 0x64e1ac8 -> 0x161c3f0 promotable_odd_drop;
  +0x17c and +0x18c -> 0x64df498 -> 0x141e264 raw_vec::handle_error;
  +0x1a9 PLT32 -> 0x63f0a50 _Unwind_Resume@plt.
  Vtable +0x20 entries 0x64040c0 -> 0x161c3f0 and 0x64040e8 -> 0x161c4c0 agree.

## Inferences and unknowns

- Names (l1_block_number, ReadPrecompile, BlockContext, input_charge) are inferred.
  The self+0x30 -> +0x28 path is observed; what the 0x30 field and the context type are
  is not recovered: BlockContext and ReadPrecompile are layout representatives.
- The error enum is a representative; only the 0x8000000000000001 out-of-gas niche is
  observed in this body.
- input_charge sits in its own path crate so it is inlined only by LTO, which reproduces
  the native code layout; that it is a separate crate in the original is an inference.

## Implementation and comparison

- Rust: `src/node115-l1-block-number-precompile/lib.rs` and `admission/lib.rs`
  (`forbid(unsafe_code)`, deps alloy-primitives and alloy-sol-types 1.7.3,
  bytes 1.11.1, tikv-jemallocator 0.6.0, locked).
- Result: 429 B built, 429 B target, 385/429 raw-equal; the 44 differing bytes are exactly
  the 11 relocation fields, in the same order and with the same symbol kinds. Placing the
  recorded slots gives **429/429**, SHA-256
  `13140101350388de26fa832d001925e1372137936c100c0d31bd66603f84b675`, on both clean builds.
- Negative controls: each of 429 single-bit flips, both length changes (truncate, extend)
  and each of 11 slot shifts by 8 fail equality.
- Tests (`tests.log`): ABI word and charge; boundaries at lengths 0, 1, 1999, 2000 for the
  exact charge, one gas short, and the admission-only limit; length 2001; u64::MAX value.

No gate is requested: this is one more complete evm function in the identity denominator.

## Offline dependencies (#3929 RR-03)

`[patch.crates-io]` resolves all 68 locked packages from vendored trees: 15 already in
`src/`, 53 added from `cargo vendor` ([inventory](packages.tsv)). 52 are in this crate's `vendor/`;
`hashbrown` is shared from `src/node115-transient-rollback-branches/physical/vendor/`.
No version changed; the lock went from 68 registry sources to 0. With an empty `CARGO_HOME`
`replay.py` still places 429/429 with the same SHA-256, and all 7 crate tests pass.

Nine of the 53 publish no license file. Each got the MIT text of its upstream repository at
the commit in its `.cargo_vcs_info.json`; nothing else in the published trees was edited:

| Crates | Upstream commit |
| --- | --- |
| `alloy-primitives`, `alloy-sol-types` 1.7.3 | `alloy-rs/core@87080853083c` |
| `alloy-sol-macro`, `-expander`, `-input`, `syn-solidity` 1.8.1 | `alloy-rs/core@4860f93cbe3c` |
| `ruint` 1.21.1 | `alloy-rs/ruint@be3f8050d63d` |
| `ruint-macro` 1.2.1 | `recmo/uint@89d58efbd4c6` |
| `valuable` 0.1.1 | `tokio-rs/valuable@9efc29b6e58c` |
