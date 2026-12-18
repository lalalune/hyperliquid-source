# RE-010 #3924: complete referral-code deque search

Component allocation: action-dispatch. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`.
Independent MIT candidate; no imported inferred source. **One complete 627-byte
function is normalized-only equal: 607 raw-equal bytes, 20 relocation bytes.**
No full-handler identity, first-party ownership percentage or gate claim.

## Gap and selection

Prior set-referrer and occupied-referral packets identify calls to `0x455c290`
and implement logical lookup outcomes, but do not supply its full compiler
comparison. Checked the component record, empty seed catalogue, all byte-window
shards and relevant packets. No window for this address exists at the review
base. `inputs.json` preserves the precise component/seed records and overlap
result, without pinning mutable registries. No existing source is modified:
its manifest dependencies remain intact. This packet's only repository code
inputs are the two hash-pinned ELF/FDE parsers. The compiler's Rust standard
library supplies the search algorithm; the local source supplies the referral
row specialization. This is shared `rust-alloc` specialization evidence, not a
newly recovered first-party algorithm.

An initial display-name insertion lead was rejected after the sharded registry
revealed existing `node115-rsc-24bda40` coverage. Its experimental candidate was
unmatched; no result from it is credited here. Earlier collector work is not
repeated or required.

## Evidence

All addresses are linked ELF VAs; ranges are half-open. FDE
`0x455c290..0x455c503` is 627 bytes, entirely executable `.text`, with no LSDA.
File offset is VA minus `0x1000`. `original.tsv` retains the complete compact
instruction listing. All conditional/unconditional branch destinations are
internal instruction boundaries, and the body ends in a return. No broad
function census is claimed.

Two digest-checked caller FDEs contain direct edges at `0x3c176c9`
(SetReferrer core `0x3c17590`) and `0x3c198ec` (registration/modification core
`0x3c193d0`). These connect the otherwise shared search specialization to the
assigned referral state task; they are not an exhaustive xref census.

Observed header offsets are capacity +0, buffer +8, head +16, count +24.
Rows stride 48 bytes; the searched string pointer/length are row +8/+16.
The wrapped case compares the first row of the second physical span before
selecting which span to search. A match at that boundary returns the first
span's length. Empty input returns miss/index zero. Each binary-search loop
retains the midpoint on <= and the previous base on >. Its final comparison
returns hit/index or miss/insertion index. The second-span result is offset
by first-span length. Five calls use slot `0x64dfb50`; `.rela.dyn` binds this
slot with `R_X86_64_GLOB_DAT` (6), symbol `memcmp`, addend zero. No other calls,
relocated data operands, vtables or allocator edges occur in this body.

Logical names, `String` and 20-byte owner type are inferred from the callers
and prior packet context. The compiler proves that `#[repr(C)] Row { String,
[u8;20] }` is a layout-compatible specialization, not that these were the
original nominal Rust types. Owners are not read by this function. Valid
sorted unique codes and valid Rust deque/string allocations are preconditions.
Malformed memory, target execution and private state are excluded.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (commit
59807616e1fa2540724bfbac14d7976d7e4a3860, LLVM 22.1.2), Python 3.12.3,
Capstone 5.0.7 and pyelftools installed:

```sh
make doctor verify > work/w18/doctor-verify.log 2>&1
python3 research/work-items/RE-010-i3924-action-dispatch-rebuild-code-search/replay.py
sha256sum -c research/work-items/RE-010-i3924-action-dispatch-rebuild-code-search/MANIFEST.sha256
git diff --check
```

Replay requires no arguments, uses no network, reads the captured ELF only,
and writes under ignored `work/w18-code-search`. It compiles twice sequentially
with edition 2021, `--crate-type=lib --emit=obj -O -Ccodegen-units=1` and checkout
path remapping. There is no new Cargo graph or dependency download. It then
runs only the authored debug/optimized tests and three deliberately mutated
Rust test candidates. `--record` is an authoring option; default replay checks
retained results without rewriting evidence.

Both object symbol sizes and the full section bytes are checked. Five compiler
`R_X86_64_GOTPCREL` (9) relocations name `memcmp`, addend -4, at offsets 101,
286, 356, 496 and 571. Only those four-byte operands are normalized. Each target
operand must independently resolve to the checked dynamic import slot. Candidate
relocation fields must be zero; source bytes are never patched/transplanted.
The two builds produce identical function bytes and relocation records.

## Results and limitations

`comparison.json` and `validation.log` retain exact tool versions, FDE/caller
hashes, raw body hashes, binding and metrics. 369,683 queries per debug and
optimized profile pass against independent linear expected results over every
subset of ten sorted codes, every physical head, and three spare-capacity
choices. Cases cover empty, full, wrapped and contiguous storage; hits, both
end misses, equal prefixes, embedded NUL queries, multibyte UTF-8 and non-ASCII
ordering. This executes the reconstruction, not captured instructions.

All 1,254 single-byte corruptions (each byte of both bodies), four dynamic
binding corruptions and four compiler relocation corruptions are rejected:
1,262 static controls total. Reverse ordering, length-only ordering and forced
zero miss-index Rust mutations each fail the same behavioral tests.

Root replay and an isolated second absolute checkout path both pass using only
this packet, the two parsers and the authenticated target. Full-suite and
catalogue updates remain coordinator work. No inventory or literal interpretation
changed, so `make reproduce` is not required for this packet.

Runtime `memcmp` implementation/binding, whole-ELF linking, caller semantic
closure, target ABI execution and complete handler identity remain open. FDE
metadata itself is validated but not compared to compiler unwind metadata.
Next integrate this dependency specialization with the caller comparison while
retaining those external-binding and full-handler gaps.
