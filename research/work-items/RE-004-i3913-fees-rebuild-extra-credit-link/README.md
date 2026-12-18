# RE-004 #3913: extra-credit relocation closure

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: fees. Base `6a4007be98dfee459ebfdcea0bf4fdd63134a766`;
coordinator w14 `e1809c5c0c0feef690aaab3cecda7ae7914f8964` inspected without
networking. Only this new packet is authored. Unrelated untracked work is preserved.
No gate request, new-function count, or whole-component identity claim.

## New result

Complete FDE **ELF VA 0x3c1a3f0..0x3c1a50b**, 283 bytes:
**283/283 linked compiler bytes equal, no masks**, under seven explicit
external symbol/address bindings. Two clean offline builds and links agree.
The old compiler body remains 260/283 raw-equal before linking; its 23 unequal
byte offsets and full raw bytes are preserved in `comparison.json`.

The earlier `RE-004-i3913-fees-credit-logic-wave1` and
`RE-004-node115-fee-credit-identity` packets recover this function but leave
relocation placement open. This packet closes that bounded comparison gap;
it does not rediscover their credit semantics or count this as another function.
`focused.json` pins the exact earlier comparison, fees component and empty seed
record, target body, FDE/CIE, one fee-settlement caller, two dynamic relocations
and Location bytes. No full mutable registry or historical Git object is needed.

## Link method and boundaries

`harness/` is an **unmodified MIT reuse** of the prior independent reconstruction;
`source-provenance.json` pins each copied file. No registered source is changed.
Its lockfile pins indexmap 2.7.1, hashbrown 0.15.2, equivalent 1.0.3 and
allocator-api2 0.2.22 with registry checksums. This is a reproducing build, not
proof of the target's dependency versions or source types. Builds require those
locked crates already cached; `--offline --locked`, two jobs, no downloads.

The original Rust object references both local section symbols and external
symbols. Replay makes a comparison object by replacing **only seven symbol
entries' section index/value/size** with SHN_ABS/observed address/zero. This
explicitly externalizes opaque helpers and the Location. Reversing those
metadata edits must recover the entire original object. Replay separately
asserts that the entire function section and relocation section are unchanged.
No instruction bytes, relocation offsets/types/addends or target bytes are
inserted into the candidate. This is boundary binding, not helper recovery.

GNU ld 2.42 applies the compiler's five PLT32, one PC32 and one GOTPCREL
relocations with `--no-relax --gc-sections`. The script places the function at
0x3c1a3f0 and its sole GOT cell at 0x64e4ea8. It retains ld's generated GOT.PLT
and discards other sections. The initial failed link that discarded GOT.PLT is
preserved in `initial-link-error.txt`. No unresolved-symbol suppression is used.

| Operand | Observed destination | Status |
| --- | --- | --- |
| direct call at +0x32 | 0x4717440 | opaque user hash |
| direct call at +0x72 | 0x3ee6280 | opaque user lookup |
| direct call at +0xb5 | 0x4717c50 | opaque user-entry default |
| direct call at +0xcc | 0x3cd7aa0 | opaque token entry |
| direct call at +0xd4 | 0x3f14bc0 | opaque token-entry default |
| LEA relocation field +0xf9 | 0x6493948 | observed Location address |
| indirect call at +0x102 | slot 0x64e4ea8 -> 0x4524e40 | actual RELATIVE addend |

The Location's RELATIVE pointer and 24-byte record resolve to
`l1/src/qtys/impl_ntl.rs:682:1`. The pointer/string record is authenticated
observation, **not emitted target data**. Helper bodies, target Location contents,
whole-program GOT/TLS layout and unwind metadata are not reconstructed by this
link. The standalone ELF is a comparison artifact and is never executed.
The harness's opaque map stand-ins, key types, layouts and logger stub do not
establish actual helper ABI/behavior; byte identity here is conditional on the
recorded boundary substitutions. Compiler source paths affect anonymous
Location symbol names; only that metadata name is canonicalized in the report.
No code or relocation fields are normalized.

## Static checks and preserved negatives

`observations.txt` contains the complete compact disassembly. Replay verifies
FDE/CIE raw records and zR/pcrel-sdata4 extent, the complete target digest,
settlement call edge, all seven rel32 destinations and both dynamic records.
It checks linked function extent and absence of unresolved relocations.

All seven deliberately wrong boundary bindings are rejected by the combined
text/GOT check. **Changing only the logger function address leaves all 283 text
bytes equal** but changes the GOT contents. This negative result is retained;
a text-only comparator would miss it. Moving the GOT slot itself changes text.
Every one-byte bit flip (283) and both truncated/extended extents are rejected.

`arithmetic.py` statically interprets only the post-lookup accumulation block,
including the logger call summary, caller-clobbered registers/flags, saturation
and terminal store. Its 121 pairs include zero, MAX, MAX-1, 2^32 and the 2^63
boundary; both carry paths visit all 14 instructions in that bounded block.
Six instruction corruptions fail (some by leaving the supported language).
The logger is assumed to return normally and not mutate the credit cell.
This is not full-function symbolic execution or target runtime testing.
The complete-function claim is raw code equality under the stated bindings.

## Reproduce

From repository root, installed rustc 1.95.0, GNU binutils, Python, pyelftools,
Capstone, and the cached locked registry crates:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-i3913-fees-rebuild-extra-credit-link/replay.py
(cd research/work-items/RE-004-i3913-fees-rebuild-extra-credit-link && sha256sum -c MANIFEST.sha256)
make doctor verify > work/w28/doctor-verify-final.log 2>&1
make reproduce > work/w28/reproduce.log 2>&1
git diff --check
```

Replay takes no arguments, validates its manifest and archived comparison,
and writes temporary outputs beneath the invoking directory's `work/`.
`NODE115_ELF` optionally supplies the same authenticated read-only artifact for
isolated replay. No other packet, source crate, generated catalogue or Git
history is a replay dependency. Two isolated copies at different absolute paths
were replayed with only this packet and the artifact input; see `verification.txt`.
Full-suite/catalogue integration remains assigned to the coordinator.

Remaining gap: validate the concrete token-entry/default helpers' ABI and bodies
against the wrapper's stand-ins, then produce actual Location data and integrate
real helper objects. The native function's raw match does not close those gaps,
fee-schedule/volume correctness, unwinding, source aliasing or whole-ELF identity.
