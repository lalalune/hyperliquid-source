# RE-010-node115-i3928-pair-b · Staking cleanup and unwind records

- Component `staking`, #3928. Static observation for Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Initial base `7e3a3e2f96ee21726add273531791fe1555c8eb8`. Shared checkout at replay `e66749bc19166b3e5412517ffb857d91c98f686a`. The staking shard, ledger, probes and verifier inputs used here were unchanged. New work is MIT.
- Question for the six functions below: do the compiled bodies behind the placed staking windows also supply the target's unwind and cleanup records?

## Evidence

Change types: non-ui

Test results: [validation.log](validation.log) records a local offline replay on Linux x86-64 with two independent compilations per configuration. Repository-wide checks belong to the coordinator.

Proof of change: All six starts are `not-built` with empty compiled digests in the [staking unwind ledger](../RE-002-i11364-staking-unwind-115/results.tsv). The [staking shard](../../byte-windows/fp-staking.json) points to wave 2 placement but preserves the original Rust candidates. Rebuilding those candidates supplies six matching compiled record digests and all 460 FDE bytes after placement. No shared ledger or registry changes.

Runtime logs: [validation.log](validation.log), [raw records and controls](records.json), [target instructions and dynamic relocations](xrefs.log). No captured or rebuilt binary was run.

All addresses below are unrebased ELF VAs with exclusive ends. For this image the metadata VAs equal file offsets in the three unwind sections. Subtract 0x1000 for .text file offsets. Names are from the independent probes.

| Batch and function | Code range | FDE VA | Bytes | LSDA VA and bytes |
|---|---|---|---:|---|
| 4 request_withdrawal | 0x3c3bbd0–0x3c3bf47 | 0xe53548 | 76 | absent |
| 4 free_balance | 0x3c3bf50–0x3c3c252 | 0xe53594 | 80 | absent |
| 6 stake_rows | 0x3dd9480–0x3dd99d3 | 0x126f1ec | 84 | 0x30e93c, 24 |
| 10 validate_profile | 0x3c3a700–0x3c3adf5 | 0x12441b4 | 84 | 0x2f839c, 40 |
| 10 enqueue | 0x36cb770–0x36cba51 | 0xe02b38 | 80 | absent |
| 10 lock_account | 0x3c3f420–0x3c3f599 | 0xe5366c | 56 | absent |

**Observed cleanup paths.** Both complete .gcc_except_table input sections match verbatim, including two zero alignment bytes each. Their nine call-site entries have action zero and no type table. Each tuple in `lsda.sites` gives function-relative start, length, landing offset and action. Zero landing means no cleanup there.

- The collector's protected interval [0x3dd97a0, 0x3dd993c) contains the second tree step, sum and growth calls. It lands at 0x3dd99a9. A zero saved count skips the indirect call. Otherwise the instructions form a size of 40 times the saved count and call through 0x64df4a0 → 0x635de30. Both paths resume at the call at 0x3dd99ce.
- Profile calls at 0x3c3a776 (slot 0x64e5be8), 0x3c3aaf3 and 0x3c3ad4b have landing offsets resolving respectively to 0x3c3ade0, 0x3c3ade2 and 0x3c3adde. The short jumps converge at 0x3c3ade2, then call 0x3d11330 and resume at 0x3c3adf0. Both resume calls target 0x63f0a50, the _Unwind_Resume PLT entry.
- The probe relocations support interpreting these paths as releasing a vector of 40-byte rows and dropping an owned profile. Those are type inferences. Callee bodies and dynamic unwinding are outside this comparison.

## Implementation and comparison

[verify.py](verify.py) uses unchanged MIT Rust probes and the binding checks of RE-008-node115-staking-identity-batch-{4,6,10}. These are standalone rustc builds without a Cargo graph. See `builds[].command` for exact flags, including ThinLTO for batches 6 and 10. The compared inputs are relocatable ELF members or saved post-LTO objects, before the final shared-library link. Input and selected object hashes are in records.json. The two builds must agree on complete selected object hashes and measurements.

- Code binds each symbol to a prior candidate SHA-256, target digest and full FDE extent. Exactly 53 four-byte compiler fields (PC32, PLT32 or GOTPCREL, addend −4) are excluded from the code comparison. Each offset, kind, symbol fragment, instruction form and destination is checked against its batch plan. The `xrefs` columns are offset, kind, addend, object symbol and target destination. The six bodies agree at 5,719/5,915 raw positions and 5,703/5,703 outside relocations. No new code credit.
- The header supplies the FDE site for each registered PC. A sequential .eh_frame walk checks record boundaries and supplies the unique preceding CIE of the compiler's augmentation. The compiler PC32 relocation identifies the function section. Recompute the CIE distance at +4 and signed PC delta at +8. For zPLR also place the signed LSDA delta at +17 from the unique full input-section occurrence in .gcc_except_table. No FDE bytes are masked. Zero of six raw object FDEs equal the target before placement.
- The zR CIE at 0xca6ed8 matches raw (24 bytes). For zPLR at 0x103d604 (32 bytes), the compiler's PC32 at +19 names DW.ref.rust_eh_personality with an absolute 64-bit relocation to rust_eh_personality. The verifier rechecks the [previously linked](../RE-002-node115-std-vtable-link/README.md) 1,439 bytes at 0x5cad7b0 and uses the unique RELATIVE slot 0x64efa28 to place that field. Both CIEs match in full. Shared CIE bytes count once.
- **Counterexample.** The original 16-codegen-unit collector build has an 88-byte final FDE at section offset 96, ending at 184. Its length word differs and it has four additional DW_CFA_nop bytes. With three units the final FDE begins at 196 and ends at 280. Its 84 bytes match after placement with identical code and LSDA. This is consistent with eight-byte section alignment. It does not identify the original build partition. Exploratory counts 4 and 8 also gave 88 bytes, while 1 and 2 lacked the selected separate symbol. Only 16 and 3 are retained and replayed for this function.
- The verifier rejects 712 mutations over the six accepted comparisons. It flips one bit at every placed byte including pointer fields and tests truncation and extension for each of six FDEs, six CIE references and two LSDAs. The 16-unit mismatch remains separate. No padding is trimmed for acceptance.

## Reproduce

From repository root with Linux x86-64, local rustc 1.95.0, a C linker and Python 3. The replay runs serially and confines temporary builds to work/i3928-pair-b. It needs no downloads. Use `--write` only to regenerate records.json.

```sh
p=research/work-items/RE-010-node115-i3928-pair-b
node=artifacts/node/115/hl-node
sha256sum "$node"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
for bounds in '0x3c3a700 0x3c3adf5' '0x3dd9480 0x3dd99d3'; do
  set -- $bounds
  objdump -d -M intel --start-address="$1" --stop-address="$2" "$node" |
    grep -E 'call +|3c3ad(de|e[025]|ed):|3dd99(a9|ac|b[146b]|bf|c3|cb):'
done
readelf -Wr "$node" | grep -E '^(00000000064(efa28|df4a0|e7b50|e5be8) |.*_Unwind_Resume@)'
```

## Results and limitations

This resolves six selected compiled unwind bindings. The header layout and LSDA locations use observed target coordinates. No independent whole-link layout, transitive helper or data identity, runtime behavior, full component denominator or gate change is claimed. The five unequal-extent staking candidates remain open. Next, test the still-unbuilt delegation records at 0x4221510 and 0x4221f40 against their original batch 7 and 11 probes.
