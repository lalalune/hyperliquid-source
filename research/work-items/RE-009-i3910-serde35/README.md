# RE-009 #3910 · Three Serde helpers used by Storage

The three complete functions match **638 of 638 raw bytes** after predicting all 25 Rust object relocations. The prior registrations matched 585 raw bytes with 15 masked fields. The result keeps their original IDs, labels, `foundation` component and `vendored-crates` dependency. It adds no ranges, data credit, Storage ownership or milestone.

The sole target is static Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The input tree was `a0f078a4c5e002326e0258e0bcdb8ca86e56c232`. Neither the node nor its reconstructed fixture ran.

| Start | Inferred role from compiler symbols and calls | Bytes | Prior raw | Old masks | Fresh fields | FDE | LSDA |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `0x17fbb40` | `serde_core::de::Error::invalid_length` for RMP | 93 | 86 | 2 | 4 | `0xcd3220` | absent |
| `0x21d8eb0` | `drop_in_place<serde_core::private::content::Content>` | 445 | 423 | 7 | 15 | `0x10dc0a0` | `0x1fff34` |
| `0x21df140` | `ContentDeserializer::invalid_type` for JSON | 100 | 76 | 6 | 6 | `0x10dd0c0` | `0x20079c` |

Capstone checks every listed call instruction from `RE-009-i3910-storage-integration/edges.tsv`. Each of `0x183e710` and `0x1968f20` calls the length diagnostic three times. `0x1fba100` calls the destructor ten times and the owned diagnostic five times. These are static call sites. Payloads, the runtime frequency of error branches and whole-node equivalence remain open.

## Compiler inputs and scope

`build.sh` makes a private copy of the MIT `RE-002-node115-deps-wave-newtypes` probe and its locked Cargo graph. It limits the probe's case list to ten generic users and compiles offline with rustc 1.95.0, LLVM 22.1.2, ThinLTO, 16 codegen units and overflow checks. `full-attempt.log` preserves partial output from the original larger probe, which exceeded the remote request time limit. Its output contributes no predictions. The reduced probe built twice with the same eight selected object digests. `build.log` records the clean repeat, including hashes of the source inputs and narrowed main.

`capture.py` exports whole compiler sections, exact symbols, relocation expressions, switch labels, literals and frame records from those objects to `compiler.json`. Source hashes include the private Serde deserializer implementations in `serde-1.0.229/src/private/de.rs`, the trait default in `serde_core-1.0.229/src/de/mod.rs` and JSON diagnostics in `serde_json-1.0.154/src/error.rs`, all MIT OR Apache-2.0, plus the MIT `rmp-serde-1.3.0/src/decode.rs`. Probe allocator glue comes from `RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs`.

## Placement before comparison

`verify.py` fills every byte of all three target functions at once and removes their FDEs from the search. Both `00` and `cc` redactions yield identical predictions. Inputs are the registered starts and sizes, compiler output and disjoint ELF observations. The verifier reads previous candidate files and compares the original bodies only after both predictions. The historical registrations identified which functions to test, so this experiment tests placement given those identities.

`predict.py` finds peer candidates by full size, all non-field bytes and normalized unwind equality. Only actual ET_REL fields are excluded for that candidate search. The final three comparisons use zero masks. Each compiler field starts with four zero bytes and gets a signed displacement `S + A - P` with `A = -4`. `predictions.json` retains all candidate sets, selected peers, symbol witnesses, expressions and counterexamples.

* Among three 182-byte `MapDeserializer::end` candidates, only `0x21defe0` references both the length and drop roots. Its iterator destructor `0x2823920` reaches local Content drop `0x2780900` and tuple drop `0x27757b0`. The local Content drop shares the compiler's recursive symbol `0x230ce30` and tuple target `0x22faae0` with the hidden destructor. The search has 31 same-shape Content drops. This shared call graph binds five recursive calls and the tuple call without choosing by proximity.
* Two more calls in the hidden destructor are local self-references at field offsets 189 and 203. Applying those alone recovers the previous unlinked 13-field form found in compiler unit 02. Linking both compiler copies gives identical final bytes. All 21 signed PC-relative switch labels imply one aligned table at `0x5e4b38`. The table is a witness only.
* The disjoint RMP owned diagnostic `0x21df0a0` shares the hidden destructor and supplies `content_unexpected` at `0x21dee30`, the display shim `0x2d49fb0` and RMP custom error `0x18be120`. Two independent unknown-variant diagnostics also use this custom error. Three other 93-byte length functions disagree on their display and custom targets. They all use the same 31-byte literal `0x44a7ff` and formatter slot `0x64df6c8`. The second slot `0x64e0a98` has the same effective target `0x1689420` and gives different bytes.
* The borrowed JSON diagnostic `0x21df1b0` shares `content_unexpected` and supplies the JSON error GOT slot `0x64e0900`. Its effective callee `0x5c54bd0` uses the unique invalid-type literal at `0x44f07a`. The same-shape alternative uses a different literal. Cleanup paths reuse the destructor, the panic slot `0x64df4c0` and the `_Unwind_Resume` PLT entry `0x63f0a50` verified against its dynamic jump slot.
* The disjoint deallocator slot `0x64df4a0` resolves to `0x635de30`. The probe's six-byte allocator adapter differs from the node's 165-byte FDE. This result establishes the call displacement only. It leaves the allocator internals and dynamic unwinder implementation outside scope.

The link assumes that shared compiler symbols in these disjoint witnesses retain their bindings in the three roots. The complete byte comparisons test that assumption on #115. They give no uniqueness claim for the original source, build graph or link order.

## Replay and controls

Run from the repository root with the pinned ELF, Python 3.12 and Capstone 5.0.7. The first command checks the saved compiler export against its source hashes. The next two additionally rebuild and re-extract on Linux x86-64 with the vendored graph and an installed rustc 1.95.0.

```sh
p=research/work-items/RE-009-i3910-serde35
python3 -B "$p/verify.py"
bash "$p/build.sh" work/serde35-repro
python3 -B "$p/verify.py" --objects work/serde35-repro/objects
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`linux.log` records the isolated one-core Boat replay of the repeat objects. `offline.log` records the first objects and optimized Python replay. `prior.json` preserves the original rows and nested candidates. `comparison.json` includes all prior field lists and raw differences, final decoded field destinations, frame digests and the 21 incoming calls. `placed.bin` contains only the three linked compiler bodies in table order.

The unwind check uses `tools/unwind_compare_115.py` to compare the range, normalized CIE and CFA program, personality identity, LSDA and types. It removes address-dependent personality and LSDA pointer values, preserves the original linked record hashes and checks each present LSDA's bytes directly. No masks apply to the code. Five substitute bindings, a changed compiler switch label and 28 separate byte corruptions all fail their respective checks.
