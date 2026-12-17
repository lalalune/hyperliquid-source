# RE-001 #3906 ready-identity caller unwind edges on node #115

Foundation worker part-foundation-42. Linux x86-64 ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base for the initial comparison was 2973fb5647009ec74c3ae5219c0a7535e87a8f9d.
Tests and successful replay on 919b287a3862753dd12f04ad84b687978d2d14cb.
The question is whether the two callers retain local payload cleanup through
the identity check and through the subsequent tracking call.

## Scope and inputs

The dependency-free no_std crate src/node115-ready-identity has one library
unit. Key and ready_contains model the qualified scan. RawRows and the C
probe expose a synthetic adapter with stricter slice validity than native.
The two integration units cover 322 interpreted rows and scalar/byte boundary
cases. They do not test unwinding. The real TLS comparison is already in
[held-identity](../RE-001-node115-held-identity/README.md). The existing
[wave 1](../RE-001-i3906-foundation-core-logic-wave1/README.md) instruction
comparison leaves the caller exception tables outside its text windows.
This packet rebuilds that project's MIT Rust harness unchanged, specifically
its OnceLock, two owned payloads and external held/tracking calls. No new
source implementation or registration. No inferred catalogue seed used.

## Observations

[Offline output](offline.txt) gives object inputs, tool versions, FDEs,
disassembly, raw equality and exception bytes. The verifier reads the signed
PC-relative pointers in .eh_frame at the indexed FDEs, checks CIE augmentation,
decodes each full text extent and checks direct local branch boundaries.
Both calls at 0x14c2a69 and 0x14c2b79 use slot 0x64dffe0 with RELATIVE
addend 0x154cd10. The 299-byte probe checks byte +32 against one.

| Caller | Exception table | Protected offsets (half open) | Landing | Drop | Tracking call outside protection |
| --- | --- | --- | --- | --- | --- |
| 0x14c2a40 | 0x172b34 | [38,87), [236,244) | 0x14c2b39 | 0x14c5640 | 0x14c2b1d |
| 0x14c2b50 | 0x172b50 | [38,87), [215,223) | 0x14c2c34 | 0x14c56b0 | 0x14c2c18 |

Both Rust object FDEs link to the right text and exception sections via
PC32 relocations. All 78/78 bytes following the two FDE augmentations match
(including trailing CFI nops). CIE distances and relocated initial PC and
LSDA pointers are excluded. Both exception tables match without masks,
50/50 meaningful bytes plus six alignment zeros. Each starts ff ff 01 15
and specifies four ULEB128 ranges, all action zero. The first and third
specify the same cleanup. The second and fourth have no landing pad.
Classification uses return PC minus one, including the print call that
returns exactly at offset 87. Each pad preserves RAX in R14, passes RBX
to its drop helper and forwards the saved value to _Unwind_Resume via PLT.
The helpers have three and two conditional release sites targeting the same
slot 0x64df4a0 as their respective normal paths.

Existing text windows rechecked for context total 531 raw equal bytes of
632 and 520/520 outside four-byte PC32, PLT32 and GOTPCREL object operands.
No new registerable text candidate. The new evidence is unwind metadata.
Each table was independently corrupted at byte 6. Landing +1 falls inside
the first mov. Landing +3 skips that mov but is instruction aligned. Both
mutations per table fail semantic checks independently of byte equality.

## Interpretation and limits

The observed cleanup covers initialization, the held check and diagnostic
call. Its absence at tracking agrees with moving the payload into that call.
Names and Option<String> types are Rust model interpretations. No proof of
the exact diagnostic, tracking implementation, allocator internals, personality
routine, dynamic unwinder or actual panic execution. A next check would trace
ownership inside 0x154c2c0 and 0x154c4e0. No target execution or gate change.

## Replay from repository root

Use Rust 1.95.0, Capstone 5.0.7 and pyelftools 0.32. Use a fresh work/f42
for a cold replay. The original locked offline build lacked cc 1.14.0.
The saved offline.lock was generated with cargo +1.95.0 generate-lockfile
--offline in a scratch copy, using cc 1.12.0 and find-msvc-tools 0.1.16.
The jemallocator dependency remains 0.6.0. A preliminary standalone std
build gave 277/253 bytes due to different deallocation calls. The replay
uses the harness release ThinLTO profile, two jobs and RUSTFLAGS
`-C relocation-model=pie -C save-temps`. Cargo build --release --locked
--offline -j2 exits 101 at link for harness externs. Only its post-ThinLTO
relocatable object is analyzed. The separate ready-identity tests link and
run normally. Raw named test results are in [tests.txt](tests.txt).

```sh
p=research/work-items/RE-001-node115-part-foundation-42-proof
make doctor
make verify
cargo +1.95.0 test --release --offline --locked -j2 --manifest-path src/node115-ready-identity/Cargo.toml --target-dir work/f42/tests
python3 "$p/verify.py" >work/f42-replay.txt
cmp "$p/offline.txt" work/f42-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
