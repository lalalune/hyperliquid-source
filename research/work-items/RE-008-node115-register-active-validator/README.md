# RE-008: node #115 `register_active_validator` (`0x4225b80..0x4225c74`): layout, call targets and reconstruction divergence

- Component ID: `staking` (identity gate, issue #3928)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observations (binary anchors) + inferences (types/layouts) + **unresolved** (no byte match)
- Scope: the one FDE `0x4225b80..0x4225c74` (244 B, body SHA-256 `34ac5d89dd487992581fb259d36fe7848c680deb6d35e93b6ddce6398cdaaea7`), its three direct callees as call-target boundaries, and its only direct caller. Callee bodies are excluded.
- Progress: no gate change; no `research/byte-windows.json` registration (no candidate has the target extent).

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-008-node115-register-active-validator/verify.py
(cd research/work-items/RE-008-node115-register-active-validator && sha256sum -c MANIFEST.sha256)
```

`verify.py` authenticates the ELF digest, asserts every anchor below, compiles `candidate.rs` with
`rustc 1.95.0 --edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes --emit=obj` (the
first-party census flags) and prints the report saved as `verify-output.json`. Static analysis and compilation only.

## Observations (asserted by verify.py)

| Item | Value |
| --- | --- |
| FDE | `0x4225b80..0x4225c74` (244 B), no LSDA |
| Only direct caller | `0x3c3d911` inside `c_staking_validator_lifecycle` (`0x3c3d480..0x3c3f412`, RE-008 crate map); the caller copies the 20-byte validator address to a stack temporary, passes its address in `rdx`, and tests the 16-bit result for `0x1a2` |
| Call `0x4225b98` | `0x3cca750..0x3ccabaf`: L1Map entry lookup, `(sret, &map = state+0x10, &key)`; converts a VecDeque map of 32 or more rows to a BTree (`cmp $0x20,len`) before searching |
| Call `0x4225bf1` | `0x37087b0..0x37088fa`: std `btree_map::VacantEntry::insert_entry`; allocates a `0x198`-byte leaf, 11 slots (`cmp $0xb`), 20-byte keys at `+0xb8`, 16-byte values at `+0`, returns `(node, height, idx, map)` |
| Call `0x4225c39` | `0x454d470..0x454d575`: `VecDeque::insert(&mut deque, idx, &(key, value))`, 40-byte rows (deque = `{cap, ptr, head, len}`) |
| Each callee | called only from this function (rel32 scan of executable segments): single-use monomorphs |
| Panic | `"Out of bounds access"` (`0x7c624d`, 20 B) via GOT `0x64df770`; `Location` `0x647dc88` = `base/src/l1_map/entry.rs:64:17` |
| Results | `mov $0x97,%ax` = *Validator already registered*; `mov $0x1a2,%ax` = `Ok(())` niche of the 16-bit error tag; stored with `mov %ax,(%rbx)` (bytes 2..8 of the error are not padding) |

Control flow: a non-zero `entry()` result byte at `+0` returns `0x97`. Vacant with a zero word at `+8` takes
the VecDeque path (`deque=+0x10`, `idx=+0x18`, key `+0x20..+0x34`), inserts `(key, 16 zero bytes)` and
bounds-checks `idx < deque.len`. Otherwise the 56-byte BTree vacant entry is **copied** to a fresh
stack slot and passed to `insert_entry` with a zero value in `rdx:rcx`; a non-zero first word of the
returned occupied entry returns `Ok`, a zero first word takes the same bounds check (merged with the
VecDeque path through `r14`/`r15`).

## Inferences (not proven)

- `L1Map<K, V>` is a hybrid `enum { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }` with a 32-row conversion threshold; its vacant/occupied entries use the null-pointer niche of the BTree variant to encode the VecDeque variant.
- The function is `fn(&mut S, Address) -> Result<(), ExchangeError>` inserting `V::default()` for a new validator; `V` is a 16-byte, 8-aligned value passed as a scalar pair. Which staking type `V` is remains **unknown**.
- The `0x1a2`-variant error enum matches the 16-bit staking/exchange error tag already seen in the crate map (`0x92`, `0x95`..`0x98`, `0x10a`..`0x154`).

## Reconstruction and comparison

`candidate.rs` is independently authored (MIT, `forbid(unsafe_code)`, no dependencies). Callee boundaries
are `#[inline(never)]` stand-ins; `btree_insert_entry` passes its argument through `black_box` so LLVM
cannot infer it `readonly` (inference: the real `insert_entry` was compiled in another codegen unit, which
is what keeps the caller-side copy). Measured against the target body (PC32/PLT32/GOTPCREL fields masked):

| Candidate | Source bytes | Equal extent | Non-reloc diffs (aligned prefix) | Equal prefix |
| --- | ---: | --- | ---: | ---: |
| `candidate_a_nested` (`Entry::Vacant(v) => v.insert(..)`) | 256 | no | 181 | 8 |
| `candidate_b_split_into_mut` (one `into_mut` per arm) | 248 | no | 96 | 40 |
| `candidate_g_merged_into_mut` (single `into_mut` after the match) | 245 | no | 184 | 29 |

- `candidate_g` reproduces the target sequence from the vacant test onward (56-byte copy, `xor edx/ecx` value,
  niche test, merged bounds check, panic tail); its only divergence is the head:
  `cmpl $0x1,0x30(%rsp); jne; mov $0x97,%ax; jmp` versus the target `mov $0x97,%ax; cmpb $0x0,0x30(%rsp); jne`.
- `candidate_b` reproduces that head exactly but duplicates the bounds check per arm instead of merging it.
- `candidate_a` copies the whole 56-byte L1Map vacant entry before branching (the target does not).
- Negative results kept: `-C panic=abort`, `debug-assertions`, `codegen-units=1/16`, `lto=thin`,
  `opt-level=2`, `target-cpu=x86-64-v2` and all 27 `inline`/`inline(always)`/none combinations of the
  three entry methods did not produce a 244-byte body.

## Results and limitations

- Raw-equal 0/1, normalized-only 0/1, unmatched 1/1 window (this FDE). No denominator change claimed.
- Recovered for the identity gate: exact extent, three call targets with extents, the panic data
  relocation target and the error/`Ok` encodings.
- Unknown: the original source shape that yields the target head together with the merged tail; the type of `V`.
- Next question: does a single-`into_mut` form whose occupied arm yields the error value (not
  `None` or an early `return`) produce the `cmpb $0` head, for example an L1Map `try_insert(..) -> Result<&mut V, OccupiedEntry>` helper?
