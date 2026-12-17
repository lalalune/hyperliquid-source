# RE-001 / #11364 / #3929: staking formatter unwind records

Component: **staking**. Target: Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout: `5f93cb001155268c038baeb06f8ba1f5594631f9`.
Fetched origin/main: `5978c354e7b99cf9945660656bae326472edcff3`.
The reused Rust source and its earlier body measurements are unchanged between
those revisions. Existing MIT repository source is compiled directly; no target
bytes are used to construct the object. New comparator code is MIT.

Bounded question: do three previously body-compared staking formatter functions
also reproduce their unwind records? This adds an unwind comparison, not new
code-byte coverage. Address searches of fetched origin/main found body/relocation,
call-site and inventory evidence, but no prior unwind comparison for these three
addresses. `checks.json` preserves the search and source comparison results.
No other component is measured or credited.

## Observations

| Target function VA | Function label from existing body packet | FDE VA / file offset | Code bytes | FDE bytes |
| --- | --- | --- | ---: | ---: |
| `0x241fce0` | `fmt_ref_cvalidator` | `0xd0b8dc` | 71 | 24 |
| `0x53d52c0` | `fmt_ref_cvalidator` | `0xf7874c` | 71 | 24 |
| `0x53d5310` | `fmt_ref_csigner` | `0xf78764` | 71 | 24 |

Fresh rustc 1.95.0 object compilation reproduces all three 71-byte code bodies
outside their actual ELF relocation fields. Across 213 code bytes, 177 are
raw-equal; the 36 differing bytes are the twelve-byte relocation mask per body.
These are normalized body bindings, not independently closed call/data targets.
The harness's address formatter is a stub; no end-to-end formatter behavior is
claimed. Names/ownership come from the existing staking body evidence, not from
unwind bytes, which cannot distinguish these functions.

All **3/3 FDEs match after normalization**, including length, 71-byte function
range, augmentation length and every CFI/padding byte. **0/3 full FDEs match
raw**: each has seven unequal bytes, all inside the CIE-reference and initial-PC
fields. There are 72 target FDE bytes total. The single shared 24-byte target
CIE matches the object CIE exactly for all three references (one unique CIE,
not three unique CIEs). Each `.eh_frame_hdr` entry resolves to the measured FDE.

The common CIE has augmentation `zR`, code alignment 1, data alignment -8,
return register 16, and `DW_EH_PE_pcrel | DW_EH_PE_sdata4` initial-PC encoding.
There is no `L` or `P` augmentation: **no LSDA or personality metadata** for these
records. FDE augmentation data is empty. Thus this packet compares unwind records;
it does not claim an LSDA match or add any exception-table coverage.

The exact CFI program is `44 0e 30 02 42 0e 08`: advance 4 bytes, set CFA offset
48, advance 66 bytes, restore CFA offset 8 at function offset 70. The initial
CIE defines CFA as `rsp+8` and return address at CFA-8. This is consistent with a
40-byte stack adjustment. Raw code, CIE, FDE and header bytes are retained in
`measurements.json`, with object section indices, symbol names, relocation types,
addends, virtual addresses and file/section offsets.

## Normalization and controls

Only FDE byte offsets **[4,12)** are zeroed: [4,8) is the backwards CIE reference;
[8,12) is the initial-PC displacement. The target CIE reference is resolved and
compared raw to the object's referenced CIE. The target initial PC is decoded
from its field VA; the object's `R_X86_64_PC32` relocation must resolve to the
selected function section at offset zero. The range must equal the full symbol
and body size. Neither range, augmentation nor CFI is masked. No CIE byte is
normalized. These checks preserve the meaning of the masked address fields.

For body binding, only four-byte operands explicitly covered by object ELF
relocations are zeroed; each offset/type/addend/symbol is recorded. Reported
PC-relative destinations are observed target displacements (for GOT relocations,
the slot, not the ultimate callee), not an independent relocation-placement proof.
Helpers, relocation destinations, data contents, vtables and whole-ELF identity
remain outside this comparison.

Twelve corruption controls are rejected: for each function, one CFI bit flip,
one FDE-range bit flip, one CIE data-alignment bit flip, and one unmasked code
bit flip. Two successive object builds are byte-identical. Default replay also
requires complete measured results to equal the committed JSON.

## Reproduce and checks

From repository root on the authorized Linux checkout, offline:

```sh
python3 research/work-items/RE-001-i11364-w35-staking-fmt-unwind/replay.py
(cd research/work-items/RE-001-i11364-w35-staking-fmt-unwind && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, pyelftools 0.33, rustc 1.95.0
(`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2), and GNU readelf 2.42.
Full rustc version and exact compile options are in `measurements.json`.
The source is `RE-008-node115-consensus-staking-logic-byte-matches/fmt_pic.rs`,
compiled as `cs_fmt_pic`, edition 2021, rlib object, opt-level 3,
overflow-checks=yes, relocation-model=pic, lto=off. Its digest and the freshly
compiled object digest are recorded. No Cargo dependencies or builds are needed.
Only one compiler runs at a time. Temporary objects are created inside this
packet directory and removed automatically. No captured or compiled ELF is run.

`make doctor` and `make verify` passed; full logs are under ignored
`work/w35-doctor.log` and `work/w35-verify.log`. Compact output and log digests are
in `checks.json`. Default replay passed after the initial `--write` measurement.
No inventory/literal analysis is changed or interpreted; `make reproduce` is not
applicable. Full suite/catalogue checks remain with the coordinator as assigned.

## Limits and next question

This is a three-function partial result, not completion of #11364 or #3929 and
not a component gate change. The two CValidator target instances share one
compiled symbol. All three functions share an identical CFI program, so unwind
identity alone is not a unique function identification. Calling relationships,
address formatting behavior and data/helper closure are not newly established.
No LSDA-bearing staking function is covered. The next question is whether an
existing staking ownership/drop harness also reproduces its cleanup call-site
and action tables; that requires a separate bounded comparison.
