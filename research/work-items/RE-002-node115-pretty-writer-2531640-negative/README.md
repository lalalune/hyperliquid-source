# RE-002 #11389 · negative probe of the unmatched pretty writer at `0x2531640`

- Component: `foundation` / `vendored-crates`; issue #11389.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `0281dbd676354e250f5545a595ac9b960f803849`.
- Claim status: exact static observations and a bounded negative rebuild result.
  The concrete key/value types and a matching source specialization remain unresolved.
- Scope: one complete FDE and the six forms in the existing `pretty_pairs` harness.
  This does not modify the reward entry, Serde owner corrections, asset serializers,
  Rust core, alt decoders, the caller, the registry, generated progress, or any gate.

## Question and result

Do the existing licensed `pretty_pairs` source forms reproduce the previously
unmatched serde_json pretty writer `0x2531640..0x2531d8e` (1,870 bytes)?

**No equal-extent candidate was emitted in this bounded sweep.** Eight offline
Linux builds used codegen units `1, 2, 4, 5, 8, 12, 16, 32`. They emitted 18,642
function instances in total (per-profile sum, not a global distinct-function
count), and `Build.run({0x2531640: 0x2531d8e})` returned no hit in every profile.
[rebuild-summary.json](rebuild-summary.json) retains each profile's emitted and
distinct counts and its six nearest extents. [nearby-candidates.json](nearby-candidates.json)
names the `by_ref`, `rebuilt_pair` and `lower_bound` functions within two bytes of
the target extent. Those unequal extents receive no aligned-byte comparison credit.

The target body SHA-256 is
`96ca2f7086ca5d4be4b09d6fa749afac6fe3513b3129a34431f65f3adda12728`.
At base `0281dbd676`, no registered window starts at `0x2531640`, and the complete
FDE is free in the registry. This is negative evidence for the tested harness, not
a proof that no other source can match.

## Exact target evidence

Addresses below are ELF virtual addresses. The FDE was independently decoded with
`tools/fde_extents.py`; [target-disassembly.txt](target-disassembly.txt) is bounded
to exactly `0x2531640..0x2531d8e` (the end is exclusive).

There is one raw direct-call xref, instruction-aligned at `0x2d57d31`, in caller
FDE `0x2d57c60..0x2d57d3b`. See [caller-disassembly.txt](caller-disassembly.txt).
No `.rela.dyn` `R_X86_64_RELATIVE` slot points to `0x2531640`. The caller's existing
registration `node115-alt-action-serialize-2d57c60` is only an edge witness; it was
not changed or reconstructed here.

The function has 19 direct call sites to four destinations; multiple sites to the
reserve helper are counted separately in the disassembly and replay:

| Destination | Complete target FDE | Sites | Interpretation boundary |
| --- | --- | ---: | --- |
| `0x23876e0` | `0x23876e0..0x23878fa` | 1 | out-of-line iterator step; concrete iterator unresolved |
| `0x231e050` | `0x231e050..0x231e0de` | 16 | buffer reserve helper |
| `0x2630fd0` | `0x2630fd0..0x26310d4` | 1 | key serialization helper; concrete key unresolved |
| `0x25bc6c0` | `0x25bc6c0..0x25bcbf3` | 1 | value serialization helper; concrete value unresolved |

Five indirect `callq *%rbx` sites use the function pointer loaded from GOT slot
`0x64df508`, whose dynamic relocation is `R_X86_64_GLOB_DAT memcpy`.
[target-relocations.txt](target-relocations.txt) also preserves these data/code
references:

| Reference | Static evidence |
| --- | --- |
| `0x64338d0` | `Location` for `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs:1979:9` |
| `0x6433900` | `Location` for `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs:1989:9` |
| `0x64df520` | `R_X86_64_RELATIVE`, addend `0x1681da0` (`panic_const_add_overflow`) |
| `0x64df848` | `R_X86_64_RELATIVE`, addend `0x1681e40` (`panic_const_sub_overflow`) |
| `0x64df508` | `R_X86_64_GLOB_DAT memcpy` |

The Locations support the serde_json pretty-writer family, not a particular map
key/value specialization. Helper and call-target closure, concrete types, vtables,
exception tables and behavior remain open.

## Source and build provenance

The candidate is the existing independently authored MIT harness at
`research/work-items/RE-002-node115-pretty-pair-writers/harness`, introduced by
`b61ea4b09642d6167c2ae859b0498c1b4b160627`. No new upstream or inferred Rust was
copied. Its lockfile pins `serde 1.0.229`, `serde_core 1.0.229`,
`serde_json 1.0.152`, `itoa 1.0.11` and their locked transitive dependencies;
those crates retain their upstream licenses.

Both build rounds used Linux x86-64, rustc `1.95.0 (59807616e 2026-04-14)`,
opt-level 3, ThinLTO, overflow checks, debug 0 and `-C save-temps`, with
`--offline --locked`. The sandbox's outbound network was disabled for every
measured build. Cargo compilation and procedural-macro build scripts ran, but the
captured node and the compiled harness executable were never run. Object files
were parsed after ThinLTO. No binary bytes were patched or transplanted.

## Comparison and corruption controls

Candidate raw equality and relocation-qualified equality are **unmeasured**, since
no candidate has the complete 1,870-byte extent. The gaps are not collapsed into a
zero or a partial match.

The extraction pipeline has a known positive control at the already registered
`0x252d310..0x252d630` (800 bytes). The 8-codegen-unit rebuild reproduces it with
741/800 raw-equal bytes, 15 four-byte relocation fields (60 masked bytes), and
740/740 equal non-relocation bytes. Flipping one non-relocation byte makes
`code_equal` reject it; flipping a byte in a relocation field leaves all 740
non-relocation bytes equal. This control validates extraction and masking only;
it is not evidence for `0x2531640`.

## Reproduce

Static authentication, FDE/xref/relocation checks and positive/corruption controls:

```sh
python3 research/work-items/RE-002-node115-pretty-writer-2531640-negative/replay.py
python3 -m unittest tests/test_pretty_writer_2531640_negative_115.py -v
```

Full offline Linux rebuild (with a populated locked Cargo cache):

```sh
python3 research/work-items/RE-002-node115-pretty-writer-2531640-negative/replay.py \
  --rebuild work/2531640-rebuild
```

`CARGO=/path/to/cargo-1.95.0` may select a direct toolchain binary; otherwise the
script invokes `cargo +1.95.0`. [offline.log](offline.log) records the second,
independent replay of all eight builds and their agreement with the committed
summary. Raw macOS LLVM `objdump` disassembly is evidence display, not a GNU/LLVM
cross-tool byte-normalization claim.

## Remaining question and limits

A next bounded question is which source-form change distinguishes the nearby
`by_ref` 1,871/1,872-byte bodies and the `rebuilt_pair`/`lower_bound` 1,868-byte
bodies from the 1,870-byte target, including the state-flag ordering noted in
#11389. This packet does not answer that question. It registers no window, changes
no generated file and advances no milestone or identity gate. Whole-helper,
relocation-referent, data/vtable, behavioral and whole-ELF gaps remain explicit.
