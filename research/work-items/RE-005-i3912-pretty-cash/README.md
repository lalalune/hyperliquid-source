# RE-005 #3912 · Four tagged pretty JSON actions with a final nonce

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static observation and bounded compiler comparison. Source baseline
`6e99d45295`, including the RE-010 rmp0814 harness lock, the trading action
serializer types, serde_json 1.0.154 under src/node-runtime/vendor and the
RE-005-i3912-tagged-order-arms ELF readers. The Rust payloads and specialization
probe are independent reconstruction. The vendored sources retain their licenses.

## Reproduce

From the repository root with two fresh output directories, Python 3 with
pyelftools, GNU nm and the offline Linux x86-64 Rust 1.95.0 cache:

```sh
set -eu
p=research/work-items/RE-005-i3912-pretty-cash
for t in a b; do bash "$p/build.sh" "work/four12$t"; done
python3 -B "$p/census.py" --builds work/four12a work/four12b
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first comparison with `--write` after the two build paths produces
bodies.bin and census.json. To register from a baseline without these four
windows use `python3 -B "$p/register.py"` then `make catalogue`.
Only the private build copies are specialized. Neither ELF runs.

## Evidence

ELF VAs and complete .text FDEs, no LSDA. census.json records the CIE and
range/CFI program (excluding the FDE's CIE distance and initial PC), caller
block bytes, relocation symbols, literal destinations and both sets of callees.

| Caller in 0x36aef70 | Variant and tag | FDE interval | Raw | Outside relocations |
| --- | --- | --- | ---: | ---: |
| 0x36b05b2 | CWithdraw / cWithdraw | [0x44b04c0, 0x44b0668) | 362/424 | 356/356 |
| 0x36b06f5 | CDeposit / cDeposit | [0x44d12a0, 0x44d1448) | 364/424 | 356/356 |
| 0x36b0205 | CUserModify / cUserModify | [0x44b6a80, 0x44b6c28) | 362/424 | 356/356 |
| 0x36af5bb | ConvertToMultiSigUser / convertToMultiSigUser | [0x44cc250, 0x44cc3f8) | 362/424 | 356/356 |

Each caller advances RDI by eight and supplies Action, the variant, type
and its tag. Each arm supplies the corresponding struct name and four
keys. In wire order the payload offsets are

| Payload | signatureChainId | hyperliquidChain | Third field | nonce |
| --- | ---: | ---: | --- | ---: |
| CWithdraw, CDeposit | 0 | 0x30 | wei at 0x20 | 0x28 |
| CUserModify | 0 | 0x28 | extendLongTermStaking at 0x29 | 0x20 |
| ConvertToMultiSigUser | 0x18 | 0x40 | signers at 0 | 0x38 |

The nonce path writes the key, checks space for two bytes, writes 0x203a
little-endian and reads the writer through R15 before loading RSI from
the payload. The reserve path at +0x19a requests two bytes. The integer call at +0x134
targets 0x43cdf40, independently reconstructed by RE-002-node115-json-vec-integers-link.
All twelve cross-arm substitutions fail even with relocation handling.

## Implementation and comparison

driver.rs uses a four-arm Chain model from the existing serializer, Wei as
a u64 newtype, a bool for the staking flag, a String for signers and a plain u64 nonce. These are type hypotheses. Companion
uses affect inlining and make no claim about the Action enum's full layout.
A stock derived nonce probe produced 427-byte bodies with an indirect nonce.
Outlining the primitive writer with the serializer argument gave 424 bytes
but a different register assignment. Passing the underlying vector directly
still reversed the final two loads until the value writer reborrowed it.

profile.py exposes this specialization in a build-local copy. It borrows
the output, outlines key, error and decimal writers, and starts nested
map/sequence values with a clone of the parent's formatter. For PrettyFormatter,
the parent retains its indentation and the end hook sets has_value.
CompactFormatter and PrettyFormatter share the default u64 writer.
This models successful built-in formatting for the measured arms only.
Arbitrary formatter state, failures, and the target's exact source choices
are unresolved. The specialized ser.rs panic location is 666:42 versus
664:42 in the node. The source paths differ. No path or location is patched
in the object. The build maps the two private output roots to the same
compiler path so LLVM private symbol names compare reproducibly.

Rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units and
LLVM inline threshold 225 yield 1,696 bytes over four complete compiler
sections. Both independent builds must agree on the objects and census.
Only the 17 four-byte ELF RELA fields per arm (PC32, PLT32, GOTPCREL,
addend -4) are excluded. Both linked and unlinked bodies pass. No raw-equal
arm. Threshold 220 yields four 301-byte bodies. Per arm, flipping one bit
in each unmasked byte fails, each masked mutation changes its decoded
destination, and a one-byte truncation is rejected.

## Results and limitations

The direct end and reserve helpers agree outside their own relocations
and have equal CFI. The other six compiled/target lengths per arm are
513/784 for serialize_struct, 186/253 and 256/334 for the common entries,
142/258 (wei), 297/291 (flag) or 188/307 (signers) for the third entry,
377/520 for serialize_key and 436/434 for write_u64. Both indirect slots
resolve via ELF RELATIVE records. The 121-byte Error::syntax candidate
at target 0x5c54800 and 18-byte panic candidate at 0x1680e60 agree
outside five and one relocation fields respectively. Panic CFI agrees.
Error::syntax has an LSDA on both sides. Its unwind and exception data,
all downstream calls and final relocation placement remain open. No vtable call observed in these arms. No helper or twin credit,
integrated serializer, whole-ELF identity, behavior or gate claim. Next
check whether shared string formatting users reproduce the larger
serialize_key and serialize_struct paths in one build.
