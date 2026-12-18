# RE-001 / #11388: VecDeque SizeWriter encoder, bounded negative result

Independent MIT Rust source and static Linux x86-64 node #115 evidence only.
Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `7938d3865f1e7c65a5c9d69608344029964ad750`.

This packet completes the bounded full-body question left by
`RE-001-i3907-r6w38-deque96-size-abi`. It does **not** restart the rejected
source-shape matrix and does not claim a full encoder match. Its durable result
is negative: no tested source-backed candidate has the required 536-byte extent,
and the closest remaining question concerns the private copy-producing field
implementation.

## Exact target accounting

The complete target FDE is `0x24e8860..0x24e8a78` (**536 bytes**), with body
SHA-256 `6933d339cfa15f1f5760104389a8022789afadc27400ea97f59a9775dcb5b374`.
The two helper FDEs are:

- `0x2788050..0x27880e7`, **151 bytes**, target body SHA-256
  `dffbe6cdd6488f508e0c49fa84514cbce75a33552cffbc5e99b584e95094f7cd`;
- `0x29360e0..0x293617b`, **155 bytes**, target body SHA-256
  `7999abac373a194cf576191552fb9925eba6de717da7a9aff50a8d350f344360`.

Their FDE record offsets are respectively `000743fc`, `000b126c`, and `000c8148`.
Replay checks the exact FDE headers and their associated CIE blocks. All three
use augmentation `zR`; no LSDA is present. Every extracted candidate function's
FDE extent and LSDA absence is checked too.

The main body calls `0x29360e0` at `0x24e888c` and `0x2788050` at `0x24e89bb`
and `0x24e89d7`. Each 96-byte element contributes checked additions of 20, two
array-helper calls, then checked addition of 1. The target copies the 32-byte
fields at element offsets 24 and 56 into separate stack temporaries before the
first helper call. It forms the address of offset 88 but does not load its value
in this sizing body. The overflow location is
`z_forks/bincode-fork/src/enc/write.rs:78:9`; replay verifies the target's
`R_X86_64_RELATIVE` panic-slot binding `0x64df520 -> 0x1681da0`.

## Rejected full-body candidates

All rows compare against the same complete 536-byte target FDE. Because every
extent differs, aligned raw and non-relocation difference counts are **null /
not applicable**, never zero. No prefix, padding, or invented offset alignment
is used. Complete body and object digests and all relocations are in
`results.json`.

| Candidate | Linkage | Main bytes | Main body SHA-256 | Result |
|---|---:|---:|---|---|
| Direct field references, `model.rs` | static | 430 | `61235f43064b58178e2c436f191d9a9130575471b2ecc28e90f1cb20343d182b` | extent mismatch |
| Direct field references, `model.rs` | PIC | 481 | `e0a26018b937897fee308cc51f51a41bc397a8562728a4a2c53f10c362fbd1bb` | extent mismatch |
| `.iter().copied()` | PIC | 610 | `3e85ab7b769e894564c2c477e2628d988950a48007d1c2ad1e0010882b9855e4` | extent mismatch |
| `for &item in &queue` | PIC | 562 | `ffd90ff0eff0368f3974a36f02e8fffed49eb986c8230b410b90919330e13eb6` | extent mismatch |
| Two jointly-live opaque temporaries | static | 539 | `bb4455f294c16623210081c7880b2f60af73b3b2a3bbbbe12f049bb860738ceb` | extent mismatch; diagnostic only |

The 562-byte row changes lowering by copying the entire 96-byte element,
including unused address bytes. The 539-byte row uses `black_box` solely as a
retained artificial lowering diagnostic. It is **not source-backed**, is not a
candidate reconstruction, and must not be used as production code or match
evidence. No by-value/C-ABI barrier or further artificial `black_box` experiment
is proposed.

Retained exploratory negatives additionally record a distinct static
`let first/second` 430-byte body, SHA-256
`c61c2be25f219a446448e97b91d6e19778cdad9a2584bb5ecbf47cad9d8f10c5`, and a
433-byte ThinLTO direct-field result. The latter did not produce the target
copies. These are not promoted to matches.

## Helper and relocation result

The static array helper is exactly 151 bytes, candidate SHA-256
`92b31d4addc03af4de4aadd420ab91ad07f73ca1d2d3fef770d0baf22312c64e`.
It has four `R_X86_64_PLT32` relocations at body offsets `0x22`, `0x39`, `0x50`,
and `0x67`, all to `bincode_fork::varint_encode_u64`, each with addend -4.
Against target `0x2788050`:

- raw differing-byte count: **12**;
- raw differing offsets: `0x22..0x24`, `0x39..0x3b`, `0x50..0x52`, and
  `0x67..0x69`;
- non-relocation differing-byte count: **0**;
- relocation-masked bytes: **16**, comprising only four-byte PC-relative
  immediates, never the preceding `e8` opcodes;
- target direct-call destinations: **`0x29360e0` at all four sites**;
- relocation-qualified equality: **true**.

The PIC helper is 155 bytes rather than 151 and uses GOT-based relocations at
`0x23`, `0x3b`, `0x53`, and `0x6b`; the four-byte extent difference is
linkage-related. This helper was already established by existing bincode
primitive work, so it contributes **zero new matched coverage** here.

The candidate varint body is 135 bytes static / 138 bytes PIC, not the target's
155-byte extent. This packet makes no varint identity claim. RE-005 separately
establishes the existing primitive match.

## Compatible layout is not private-type recovery

The independently authored witness uses only this compatible layout:

```rust
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Element {
    pub address: [u8; 20],
    pub first: [u64; 4],
    pub second: [u64; 4],
    pub flag: bool,
}
```

It has size 96, alignment 8, and offsets 24, 56, and 88. These properties are
established. Field names, application type, integer signedness/domain, and the
last field's exact type are not recovered. `bool` is only a one-byte sizing
stand-in. The model is not represented as the original declaration.

## Upstream derive and ruint do not explain the copies

The upstream bincode derive expansion examined for this investigation forwards
field references as `Encode::encode(&self.field, encoder)?`; that does not by
itself explain the two target stack materializations. See the documented derive
expansion at <https://docs.rs/bincode/latest/bincode/derive.Encode.html>.

Public ruint v1.21.1 `src/support/bincode_2.rs` implements bincode-2 encoding as:

```rust
return Encode::encode(self.as_le_slice(), encoder);
```

That is a length-prefixed raw little-endian byte slice, not four varint `u64`
limbs, so upstream ruint does not explain the target helper sequence. The initial
bincode-2 implementation at commit
`5565522d354fa933451508569c05ce3ee9b67e41` has the same behavior. Sources:
<https://github.com/recmo/uint/blob/v1.21.1/src/support/bincode_2.rs> and
<https://github.com/recmo/uint/commit/5565522d354fa933451508569c05ce3ee9b67e41>.
The current-main census harness lockfile selects ruint 1.18.0, while registry
evidence also references 1.21.1. Neither observation identifies the private node
field type or rules out private-fork changes.

**Closest source-backed question:** which private element/limb type or private
encoding implementation materializes both 32-byte values before calling the
four-varint helper, given that upstream derive forwards references and upstream
ruint encodes a little-endian byte slice?

## Deterministic offline replay

From repository root on Linux x86-64, with rustc 1.95.0, `readelf`, Python,
pyelftools 0.33, and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-001-i11388-kimi-bincode-vecdeque/verify.py
python3 -B research/work-items/RE-001-i11388-kimi-bincode-vecdeque/verify.py
(cd research/work-items/RE-001-i11388-kimi-bincode-vecdeque && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates `results.json`, `bodies.bin`, `target.asm`, and
`candidate.asm`. Default mode rebuilds everything and requires byte-for-byte
equality with those retained artifacts. Each invocation performs two complete
builds in separate ignored directories under `work/i11388-bincode-vecdeque/replay`.
The library uses edition 2021, `opt-level=3`, overflow checks, embedded bitcode,
and a normalized build-path prefix. Candidates use `opt-level=3`, overflow
checks, and the recorded static/PIC relocation model. Both library archives and
all five candidate objects are required to be byte-identical across builds. No
Cargo command, network, target execution, captured-code execution, or external
repository Python import is used.

Six corruption controls must reject wrong target FDE bounds, a non-relocation
helper byte, a call opcode outside the relocation mask, a wrong candidate
relocation destination, a wrong target direct-call destination, and a wrong
helper length. The retained target and candidate disassemblies cover every byte
of each recorded body.

## Scope and remaining gaps

**New matched coverage: 0 bytes. New whole-function main matches: 0. Byte-window
registration: none. Full-scope gate claim: none.** No generated catalogue or
progress file is hand-edited. This packet does not claim native error-enum
identity, allocation behavior, write-pass equivalence, private application type
recovery, or whole-node equivalence. The final one-byte field type and the
private implementation responsible for the copies remain unresolved.

## Repository validation on the packet tree

`make doctor`, `make verify`, and `make reproduce` pass; their outputs are
retained in `doctor-verify.log` and `reproduce.log`. Both focused default replays
pass. `make catalogue` and `make catalogue-check` were each run and both stop in
the unchanged base registry loader at `tools/byte_progress.py:335` with
`ValueError: Relocation record belongs to another window`. The failure logs are
retained. `git status` showed no tracked modification before or after these
commands, and this packet adds no registry/relocation row, so the failure is not
attributable to the packet. No unrelated registry or tooling repair is included,
and no catalogue success is claimed. The optional broad `make test` target was
started but stopped after its 3,527-script scope became apparent; it is not
claimed as validation.
