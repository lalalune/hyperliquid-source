# RE-001 / #11364 / #3929: vaults subaccount unwind records

Worker 29; component **vaults** only. Bounded question: do the fresh Rust
reconstructions of `SubAccountTracker::master_lookup` and `is_sub_account`
reproduce their previously uncompared node #115 unwind records?

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF virtual addresses, not runtime or rebased addresses.
Source checkout: `c38a42b22b834eb94e0957974220cdad4dd6bbf6`.
Fetched origin/main: `5978c354e7b99cf9945660656bae326472edcff3`.
The reused MIT Rust sources in
`research/work-items/RE-007-node115-risk-exchange-vaults-logic-byte-matches/`
are unchanged against that origin revision. Their exact hashes are in measurements.
No existing evidence packet, shared source or registry is modified.

## Observations

| Function | Target extent | FDE VA and file offset | FDE size | Raw FDE | Normalized FDE |
| --- | --- | --- | --- | --- | --- |
| master_lookup | 0x366af60..0x366b035 | 0xdfd7f0 | 64 B | 7 differing bytes | equal |
| is_sub_account | 0x366b040..0x366b0c6 | 0xdfd830 | 44 B | 7 differing bytes | equal |

Denominator: two vaults functions, 347 body bytes and 108 FDE bytes.
Raw FDE equality is 0/2; normalized equality is 2/2. Both referenced CIEs
are raw-equal to the fresh object's CIE (not two distinct target CIE claims).
Raw FDE differences are at record-relative offsets 4, 5, 6, 8, 9, 10, 11.
Only fields [4,8), the CIE back-reference, and [8,12), the initial-PC relocation,
are zeroed for normalization. Lengths, ranges, augmentation lengths, CFI
instructions and trailing padding remain untouched and compare exactly.
The complete original and object FDE/CIE hex is retained in measurements.json,
along with section offsets, file offsets, symbols and source hashes.

The common CIE is version 1, augmentation `zR`, code alignment 1, data alignment
-8, return register 16, FDE address encoding 0x1b (PC-relative signed 4-byte).
Neither selected record carries an LSDA or personality encoding. This is an
observed absence, not an exception-table comparison claim.

The fresh bodies are 198/213 and 127/134 raw-equal bytes respectively, and
match fully outside actual ELF relocation operands. Measurements retain each
relocation offset, width, type, addend and symbol plus every raw difference.
Each symbol has value zero in its own exact-size text section. Its FDE is bound
through an R_X86_64_PC32 initial-PC relocation to that same section at offset
zero; the target FDE initial PC and range independently establish its extent.
Function names and component ownership come from the earlier source packet;
the new observation is the bound unwind-record equality.

## Reproduce

From repository root, with installed rustc 1.95.0 and Python pyelftools:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i11364-w29-vaults-subaccount-unwind/replay.py
(cd research/work-items/RE-001-i11364-w29-vaults-subaccount-unwind && sha256sum -c MANIFEST.sha256)
```

The default replay freshly compiles the existing Rust harness, parses both ELF
files statically, runs four corruption controls and requires exact equality to
the committed measurements. `--write` regenerates measurements for review.
Temporary compiler outputs stay within this packet and are removed on exit.
No captured or freshly built executable is run. Builds are sequential, using
one rustc process at a time. Exact compiler commands/options and tool versions
are in measurements.json; `$BUILD` denotes a fresh packet-local directory.
The original harness contains other components, but this packet selects and
compares only the two vaults functions. It imports no executable verifier.

Two consecutive fresh builds reproduced the measurements. For each FDE, a
one-bit CFI mutation and a one-bit range mutation are rejected after the stated
normalization (four controls total). Target digest, symbol size, section size,
relocation type, CIE encoding and augmentation size are also checked explicitly.
Repository baseline checks and origin inspection are recorded in checks.json.

## Limits and next question

The helper implementations in the reused harness are projections/stubs. Body
relocations are masked, not resolved here; call-target, helper, data and ABI
closure remain separate obligations. These records do not prove full vaults
behavior, exception coverage, or whole-ELF equivalence. No progress gate is
requested. No inventory or literal inputs are interpreted or changed, so
`make reproduce` is not applicable; full suite/catalogue checks are assigned
to the coordinator. Next: select a vaults function with a real LSDA and bind
its landing-pad/call-site records to its rebuilt body.

The compiler receives repository-relative source paths. Using absolute paths in two different checkout directories shifted the object file offsets by eight bytes. The recorded section offsets, FDE bytes, symbols, code and relocation entries were identical. The replay compares all fields, including the file offsets, after rebuilding with the relative paths.
