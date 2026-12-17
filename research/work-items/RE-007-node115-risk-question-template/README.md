# RE-007: node #115 question template name 0x3c0c7c0 (relocation-qualified)

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: complete `.eh_frame` FDE `0x3c0c7c0..0x3c0c8ac` (236 B, no LSDA),
  newly registered (no registry window overlapped it before this packet).
- Crate: `src/node115-risk-question-template` (MIT, `#![forbid(unsafe_code)]`),
  tikv-jemallocator 0.6.0 global allocator, `lto = "thin"`, 16 codegen units,
  overflow checks; the compared object is the post-ThinLTO `.rcgu.o` from `-C save-temps`.
- Claim status: relocation-qualified (236 B, 209 raw-equal, 7 relocation fields,
  0 non-relocation differences); CFI rows equal the target FDE
  (`cfi.sh | cfi_compare.py`). Names and types are inferences. No gate changes.

## Observations (binary)

`0x3c0c7c0(out, name: &String)`, result tag u16 at `out+0`:

1. Length `< 9`, or the first 9 bytes differ from `template:` (one 8-byte
   immediate `0x6574616c706d6574` plus byte `0x3a`): tag `0x191` with the
   `&str` "question is not from a template" (`0x7bb4b3`, 31 B) at `+0x8/+0x10`.
2. Otherwise the same error value is first built on the stack and dropped
   through `0x3d08df0` (842 B FDE with LSDA, not registered, not credited
   here), then `len - 9` bytes are copied into a new allocation
   (GOT `0x64df480` = jemalloc `malloc`, `memcpy` GOT `0x64df508`, errors to
   GOT `0x64df498` = `alloc::raw_vec::handle_error`), result tag `0x1a2`
   with the String (cap, ptr, len) at `+0x8`.
3. Reached only through the pointer at `0x64e7dd0` (R_X86_64_RELATIVE), called
   indirectly from 3 sites in functions of 8544 B FDEs (`callers.py`, `offline.log`).

## Inferences

- Source shape: `name.strip_prefix("template:").ok_or(RiskError::Static(..))?.to_string()`;
  the eager `ok_or` argument explains the drop on the success path.
- The error type is the RiskError of `../RE-007-node115-risk-question-outcome`
  (same Static `0x191` and Ok niche `0x1a2`). Matching needs it to be 0x78
  bytes with a drop glue that is not inlined; the rebuild gets both with filler
  variants whose names and payloads are invented. The real variant list is unknown.

## Negative results

- Without jemalloc/ThinLTO (`--emit=obj`, codegen-units 1, system allocator) the
  allocation goes through `__rust_alloc` and does not match (notes of the
  earlier draft; not rebuilt here).
- With a 0x70-byte RiskError the error value sits at `rsp+8` instead of `rsp`
  (`lea rdi,[rsp+0x8]` vs `mov rdi,rsp`), 239 B instead of 236 B
  (`offline.log`).

## Reproduce

```
python3 research/work-items/RE-007-node115-risk-question-template/verify.py --rebuild --report
sh research/work-items/RE-007-node115-risk-question-template/cfi.sh | python3 research/work-items/RE-007-node115-risk-question-template/cfi_compare.py
python3 research/work-items/RE-007-node115-risk-question-template/callers.py 0x3c0c7c0
cargo +1.95.0 test --manifest-path src/node115-risk-question-template/Cargo.toml --offline --locked
python3 research/work-items/RE-007-node115-risk-question-template/register.py
```
The rebuild uses tikv-jemallocator 0.6.0 / tikv-jemalloc-sys 0.6.1 and their build
dependencies from trees in the repository, so it needs no registry cache. `callers.py` needs
`work/index/node-115-fde.tsv` from `make fde-index`. Nothing here runs the captured node.
