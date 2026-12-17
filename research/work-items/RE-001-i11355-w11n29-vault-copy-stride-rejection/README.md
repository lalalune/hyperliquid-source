# RE-001 #11355 / #3929: reject a near-copy of the vault user_states wrapper

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `28db14324bba70fec04fd2692ad2adbec7958044` (coordinator/w11 snapshot).
Worker 29; new packet only; MIT. No registry or acceptance-gate changes requested.

## Question and selection

Can uncovered `[0x293fcb0,0x293fdd1)` reuse the compiled vault
`user_states` wrapper at `[0x293e850,0x293e971)` as an exact copy?
**No.** The equal 289-byte extents hide four non-relocation byte differences,
a different key, and a different collect helper. This is a decisive negative
comparison, not a recovered vault type or an exact-copy registration.

The replay scans complete-FDE registered vault windows and labels containing
`collateral`, using every size and all operand-field positions, against uncovered
FDEs. On this snapshot there are 109 distinct shapes and no uncovered exact-shape
candidate. Overlap testing uses prefix-maximum ends, so nested windows cannot
hide coverage. A relaxed same-size comparison identified this four-byte near-copy.
This is not a whole-node search or an assertion that no other copies exist.

The address already appears in residual ledgers, a twin-class index, direct-call
closure and an unowned ABCI allocation row. Searches found no prior detailed
key/stride/CFI rejection of this pair. Those indexing/allocation records do not
supply semantic ownership. The old worker packet and reserved addresses are
untouched. The comparison belongs to the vault copy audit; **candidate ownership
remains open**. One decoded caller edge is `0x2928f57` in FDE `0x2928d10`.

## Evidence

All coordinates are original ELF virtual addresses. `observations.json` contains
both complete annotated instruction streams, body hashes, all operand destinations,
raw FDE/CIE records, helper differences and the registered-source comparison.
No target machine code is used as executable source.

| Offset | Candidate | Registered vault | Consequence |
| --- | --- | --- | --- |
| `+0x21` RIP displacement | `0x5fe990`, `h` | `0x5fe7b3`, `user_states` | Distinct read-only key slices |
| `+0x26` immediate | 1 | 11 | Exact slice lengths, not NUL-terminated guesses |
| `+0x37` call displacement | `0x25e8750` | same | Identical key-write helper referent |
| `+0xc2`, `+0xca`, `+0xd2` SIB bytes | multiply index by 5 then 8 | multiply by 9 then 8 | 40-byte versus 72-byte elements |
| `+0x111` call displacement | `0x2249950` | `0x2229d90` | Collect helpers are not equivalent |

Only the three four-byte displacement fields at offsets 33, 55 and 273 are
masked. The key-length immediate and SIB bytes are **never masked**. Every other
byte is compared, including all internal branch operands, stack offsets and
absolute immediates. All branch destinations are decoded instruction boundaries
inside their FDE; both ranges end in RET. There are no indirect calls, GOT reads,
jump tables or vtable references in either wrapper. There are no dynamic
relocations inside either body or either exact-length key slice. Adjacent string
pool bytes are not part of either key.

Both collect helpers have 1,451-byte FDEs, but differ outside operand masks at
11 bytes: the division reciprocal at `+0x32..+0x39`, element advance 40/72 at
`+0x1d1`, and field offsets 8/24 at `+0x1dd` and `+0x1ee`. Thus the wrapper
rejection does not rest only on field names. The full transitive helper closure
is not claimed: a demonstrated local mismatch suffices to reject equivalence.

The existing MIT registry source body is read unchanged and digest-checked:
`RE-001-i3925-vaults-rmp-serializers-wave1/bodies.bin`, first 289 bytes.
Its registered relocation rows qualify against the vault body and fail against
the candidate. The replay preserves both raw comparison results. It neither
patches that body nor treats target bytes as newly compiled Rust.

### CFI

FDEs are `0xd705f8` (candidate) and `0xd70238` (vault), each 60 bytes;
both reference CIE `0xca6ed8`. The CIE is `zR`, with pcrel sdata4 FDE addresses,
code alignment 1, data alignment -8 and return register 16. Both have zero-length
FDE augmentation and no LSDA/personality. Removing **only** the CIE-backreference
and initial-PC fields (record bytes 4–11) leaves identical complete records,
including the 289-byte extent and every CFI opcode/padding byte.
The CFA grows through 16/24/32/40 to 112 bytes, then returns to 40/32/24/16/8
through the epilogue, matching the decoded pushes, local stack and pops.
Unwind equality is a positive control, not evidence of data/type equivalence.

## Independent Rust and controls

`model.rs` independently expresses the entire wrapper's own machine-word control
flow: optional key write, non-2 key-result short circuit, sentinel tree variant,
empty/contiguous/wrapped deque descriptor construction and collect call. Helpers
are explicit callbacks. Pointers are symbolic integers and never dereferenced.
The model does not implement MessagePack, the two collect functions, allocation,
or target error ABI; its `Outcome` is a test observation interface.

Tests check deque slice addresses against an independent modulo-index oracle for
both element strides and capacities 1–32, every valid head/length, plus tree
absence/presence, extreme words, key failure tags and a concrete cross-stride
counterexample. Impossible container layouts test only wrapping machine arithmetic;
calling captured Rust with invalid layouts is neither done nor asserted safe.
Two fresh rustc 1.95.0 offline builds produce identical test-executable hashes
and both run the three test groups. **The model's machine code is not claimed to
match the target.** Actual compiled-source comparison here is the existing vault
source body versus both target bodies, with the negative result preserved.

Static controls include self-comparison; all 289 one-byte body mutations (277
outside operands rejected, 12 inside masks detected as changed destinations);
52 one-byte CFI mutations outside address fields; three extent mutations; and
four incorrect key slices. An observation snapshot check catches drift in every
reported instruction, operand, CFI byte and source comparison. No captured binary
is executed. No source from unlicensed inferred output is copied.

## Reproduce

From repository root, no arguments or network required:

```sh
python3 -B research/work-items/RE-001-i11355-w11n29-vault-copy-stride-rejection/replay.py
```

Requires Python 3.12, Capstone 5.0.7, the repository ELF/FDE readers, and locally
installed rustc 1.95.0. Build options are `--edition=2021 --test -C opt-level=3
-C overflow-checks=true`; no Cargo dependencies or lockfile are invented.
Temporary build outputs are created under this packet and removed on completion.
`offline.log` preserves the focused replay. `reproduce.log` preserves the required
inventory/literal reproduction check. `checks.log` records repository checks.
`MANIFEST.sha256` binds all retained files except itself.

## Validation outcome

- `make doctor verify`: passed on the clean coordinator snapshot before research.
  Analysis tools were ready; exact rebuild evidence remains incomplete and Ghidra
  is unavailable. Neither is required for this static packet.
- No-argument replay: passed; two identical Rust builds, both test runs passed.
- `make reproduce`: passed for the retained node and visor inventories; no target execution.
- `git diff --check`: passed.
- `make catalogue-check`: exit 2, reporting stale
  `research/catalogue/byte-coverage.json`. No shared catalogue, registry or
  inventory file was changed by this packet; the stale snapshot is left intact.
- An optional full-repository test invocation was interrupted through the
  controller (exit 130). No full-suite success or completed test count is claimed.
  The focused packet tests above are the completed validation scope.

## Limits and next question

This closes only the proposed copy relationship. It supplies no numerical credit,
new registered windows, whole-function compiled Rust identity, ownership transfer,
full helper implementation, or integrated-node claim. The two original wrapper
extents are fully inspected; FDE coverage alone does not establish all functions.
The next substantive question is the caller's own type/layout evidence and the
40-byte collect helper's actual element semantics; neither follows from resemblance
to the vault iterator. Do not label the candidate `Vault::user_states`.
