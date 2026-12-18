# RE-001-i3925-vaults-subaccount-modify-cleanup

Issue #3925 (`vaults`). Target: Linux x86-64 `hl-node` #115,
`artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `873975a9a440a96687b831621341ec2580015c43`. New evidence and Rust harness changes are MIT.

## Bounded question and result

Can the earlier `SubAccountTracker::modify_sub_account` harness at ELF VA
`[0x366b0d0,0x366b350)` recover the target's two exception-cleanup landing pads without
claiming a compiled-byte match?

**Partial narrowing only.** Changing the optional-label borrow to `action.name.as_deref()`
reproduces two distinct cleanup pads and improves the normalized instruction comparison from
96 to 134 matching instructions out of 157 target instructions. The complete FDE still does
not match. No byte window, normalized byte count, component ownership, or acceptance gate is
added or changed.

| Build | Body bytes | Instructions | Normalized equal / 157 | Cleanup pads | Non-equal opcode groups |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original `&action.name` control | 541 | 139 | 96 | 1 | 23 |
| `action.name.as_deref()` candidate | 573 | 145 | **134** | **2** | **6** |
| Authenticated target | 640 | 157 | 157 | 2 | 0 |

The candidate and control bodies are complete object sections, not truncated target prefixes.
Their unequal target extents preclude an aligned-byte comparison or registry entry.

## Binary observations

The authenticated target FDE is 640 bytes with SHA-256
`6e3cbb2b1cf0f9b405ee1a77401e228b18912a763e4e019ab307321d253e9fc3`.
Its LSDA assigns the map lookup at `0x366b0fe` to pad `0x366b329` and the label validation
call at `0x366b1e7` to pad `0x366b324`. The lookup pad checks the optional label before its
release; the validation pad enters after the option is known to be present. See `target.dis`.

Two independent fresh candidate builds produce the same 573-byte body, SHA-256
`c627fad2d5145b8de677c0f0ee274092234504ae0f773cf6bc4b25f0f13e90fb`, and the same seven
relocation records. The linked candidate's LSDA likewise has two pads, at function-relative
offsets `0x211` and `0x216`. `candidate.dis` and `records.json` retain the instructions,
PC32/PLT32/GOTPCREL fields, symbols, addends, and hashes. `candidate.bin` is independently
compiled unlinked output with relocation fields unresolved.

The original-source control is rebuilt by replacing only `action.name.as_deref()` with
`&action.name`. It returns to one cleanup pad, 139 instructions, 96 normalized matches, and 23
non-equal opcode groups. This control shows that the cleanup improvement is caused by the
borrow form rather than a fresh-build coincidence.

## Remaining differences and limits

Six normalized opcode groups remain. In particular, LLVM still tail-merges the candidate's
missing-master and missing-child error construction, while the target has separate blocks.
The candidate also has different normal-path label-pointer loads and error-residual stores.
The second tag-`0x158` site has residual offsets `[0x10,0x8]`; the target has `[0x8]` at that
site. These residuals are observed layout/codegen facts, not semantic error fields.

The seven unlinked relocation destinations are recorded but are **not** claimed as placed or
validated against the target. The original source signature and generic length-gate definition
remain inferred. No complete function identity, relocation closure, whole-component
denominator, behavior change, or gate completion is asserted. The vaults `identity` gate stays
false. The next bounded question is how to inhibit the remaining error-block tail merge while
preserving the two cleanup pads and correcting the normal-path residuals.

## Reproduce

Static analysis and independent Rust compilation only; no captured executable is run. Requires
Python 3.12.3, GNU objdump/objcopy 2.42, Cargo 1.95.0 (`f2d3ce0bd`), rustc 1.95.0
(`59807616e`, LLVM 22.1.2), and the locked Cargo dependencies already available offline.
From the repository root:

```sh
p=research/work-items/RE-001-i3925-vaults-subaccount-modify-cleanup
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_vaults_i3925_subaccount_modify_cleanup_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py` authenticates the target, checks its FDE/LSDA and the absence of a registered
overlap, builds the candidate twice in fresh target directories with
`cargo +1.95.0 build --locked --offline --release`, compares their complete object bodies and
relocation records, then builds the original-source control. `offline.log` is the observed
generation run. `--write` is reserved for deliberate evidence regeneration.
