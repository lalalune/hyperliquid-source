# RE-007 #3920 · DEX approval caller identity near miss

- **Component:** `dex-registry` (GitHub issue #3920)
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Base:** `456c5f3bac1670c34efd6600ee188bd54af4032d`
- **Bounded question:** can the sole registry-only open FDE `0x4527670..0x4527821` (433 B) be rebuilt from the existing approval projection?
- **Claim status:** static observations plus an independently authored Rust near match. **Unmatched extent mismatch; no identity credit and no gate change.**

## Result

The previous behavior packet built a 610-byte caller because it inlined tree traversal. This packet establishes enough of the call ABI and cleanup/source shape to reduce the candidate to **435 bytes**, but the target remains **433 bytes**. The candidate is therefore deliberately **not registered** in `research/byte-windows/`, and raw-equal/normalized-byte credit is not calculated across unequal extents.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Target FDE body | 433 | `f43a04d263a5aaba601f3ab680d3cb940bd3fd9297b30c2596c47e0500178e3f` |
| Rust candidate body | 435 | `e8848331348fca16aa6136fd75fc5bab503c3256bac43f90fb822b9ac5a9d762` |

The target FDE is re-decoded from the authenticated ELF. `records.json` records `comparison_mode: extent-mismatch`, `relocation_qualified: false`, `registered_window: false`, and `identity_credit: false`. [target.disasm](target.disasm) and [candidate.disasm](candidate.disasm) are the complete bodies, not selected matching excerpts.

## New target-grounded observations

1. The tree-search call at target `0x452772e` returns through an sret buffer. Its result has a 32-bit `1 == missing` tag at stack `+0x10`, a node pointer at `+0x18`, and an index at `+0x28`. The caller computes `node + 0xe8 + 2*index` and reads the first value byte. A `Result<Found, ()>` stand-in reproduces that call/result shape.
2. Eager `.ok_or(Error::Required)` constructs an error that is dropped on later success paths; the target has no such cleanup. Lazy `.ok_or_else(|| Error::Required)` removes that mismatch.
3. The success path rereads the approval-table tag and compares it with `i64::MIN + 1`. A raw, non-volatile tag read retains this operation and compiles to the target's single memory comparison.
4. The final candidate has the same subsequent instruction order at a +2-byte candidate offset. The remaining source-level codegen difference is exact: the target stores `r8d` to `[rsp+4]` on entry (5 B), whereas the candidate moves `r8d` to `ebp` at candidate `+0x1b` (3 B) and spills `ebp` to `[rsp+4]` at `+0x4c` (4 B). Branch displacements and relocated operands shift accordingly.

The direct target helpers remain at `0x44e0810`, `0x35bea90`, and `0x455ada0`. Their addresses are observations from the authenticated disassembly; their source identities are not established here.

## Rebuild devices and limits

- `tree_search` is a noinline stand-in that returns a synthetic `Found` value. It preserves the unresolved helper's ABI but **is not a reconstruction of tree search**. The binary produced by this packet is build-only and no behavior fixtures are run for it.
- `Found.padding` preserves the observed index offset. Its original field meaning, if any, is unknown.
- The raw final tag read and noinline annotations are codegen devices, not claims about original source types or annotations.
- ThinLTO was rejected experimentally: the earlier projection built 591 B and changed cleanup flow. A volatile reducing-flag read built 432 B but substantially changed control flow. `Cell<bool>` optimized back to the same 435-B candidate. These are negative results, not alternative matches.
- The 2-B caller mismatch and all helper bodies remain open. No whole-registry denominator, behavior gate, identity gate, or progress counter is changed.

## Reproduce

Environment: Linux x86-64, Python 3.12.3, rustc 1.95.0 (`59807616e 2026-04-14`), Capstone 5.0.7, Cargo dependencies locked and offline. Only the new Rust probe is compiled; the captured node is never executed.

```sh
cd research/work-items/RE-007-node115-dex-registry-approval-identity
python3 -B verify.py --write --self-test       # two fresh builds, regenerate, 18 corruption controls
python3 -B verify.py --verify-only --self-test # committed artifacts only
sha256sum -c MANIFEST.sha256
cd ../../..
python3 -B -m unittest tests.test_dex_registry_approval_identity_115
```

The verifier authenticates the target, checks the exact FDE and body hashes, requires the documented 435-versus-433 mismatch, rejects any attempt to mark it qualified, verifies both complete disassemblies, and checks two fresh builds for drift. The 18 rejected controls comprise candidate/record corruption, false qualification, an altered FDE, and 13 target instruction mutations inherited from the static approval decoder.

**Next question:** reproduce the entry spill schedule without changing any later instruction, then establish the tree-search helper body and its callees before requesting window credit.

New Rust and documentation in this packet are MIT. Imported target bytes and existing support projection retain their existing terms.
