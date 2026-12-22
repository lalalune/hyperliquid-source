# RE-020 i3924: revm EvmState::from_iter and the (Address, Account) drop it unwinds through (2 windows, 472 B, upstream)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **foundation**; dependencies **rust-std** (std `HashMap` `FromIterator`) and **rust-core** (drop glue),
instantiated for revm-state 41.0.0 `Account` and alloy-primitives `Address`. Upstream generic code, not first-party credit.
Static analysis only; the node binary was never run.

## Result

`crate/` (MIT) is the RE-002 wave-7 manifest and lockfile (`RE-002-node115-rust-vendor-wave7-census/w7_evm_alloy_revm_crypto`)
with the two probe files of `RE-002-revm-journal-writer` (a full mainnet revm EVM over `EmptyDB`), plus one `inline(never)` function
`one(a: (Address, Account)) -> EvmState { EvmState::from_iter([a]) }` in the library. Build: rustc 1.95.0, thin LTO, 8 codegen
units for the probe package, tikv-jemallocator 0.6.0, features as in the journal packet. Two node FDEs equal rebuilt functions
outside their linker relocation fields (`offline.log`):

| node FDE | bytes | rebuilt function |
|---|---|---|
| `0x23bb360` | 246 | `<HashMap<Address, Account, FbBuildHasher<20>> as FromIterator<(Address, Account)>>::from_iter` for `[_; 1]` |
| `0x243aa10` | 226 | `drop_in_place::<(Address, Account)>` |

Observations: `0x23bb360` derives the foldhash per-hasher seed inline (thread-pointer word at `fs:-0x578`, multipliers
`0x13198a2e03707344` and `0xa4093822299f31d0`), checks the global seed state byte through GOT `0x64dfa78`, copies the 0xa8-byte
array, calls `Extend::extend` `0x296de00` and drops the entry with `0x243aa10` (or the partial map with `0x2a03b50`) when unwinding.
Its only caller in #115 is `0x2a2ffe0`. Inference, not committed evidence: smaller scratch probes (the one function alone in a
bin or a lib) gave a longer body that calls the thread-local accessor closure out of line, while #115 has no out-of-line accessor
for that word; with the revm EVM in the same library the seed code is inlined as in #115.

`0x239dc10` (`[MaybeUninit<(Address, Account)>; 1]::partial_drop`, 119 B, also rebuilt here) is already registered on main as
`node115-partial168-239dc10`; it is not registered again.

## Limits

- Relocation fields are masked. Seven destinations are unproven (`offline.log`): the two `R_X86_64_TPOFF32` fields of the seed
  word (node `-0x578`, rebuilt `-0x68`; a thread-pointer offset cannot be named from #115 alone), GOT `0x64dfa78` (the foldhash
  global seed storage pointer named by RE-002-revm-journal-writer), the 16-byte empty-table constant at `0x642edb0` (holds a
  pointer), the call to `Extend::extend` `0x296de00` (rebuilt 941 B against 860 B, not matched), and the two `Arc::drop_slow`
  calls through GOT `0x64e4fa8` in the drop.
- The owners table names lead crate:keccak_asm for these functions by the callers-dependency rule; the code is std/core generic
  code over revm/alloy types and is tagged rust-std / rust-core here.
- No component gate changes.

Reproduce: `python3 research/work-items/RE-020-i3924-evmstate-account-drops/verify.py --build` (rebuilds, about 4 minutes).
