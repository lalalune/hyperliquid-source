# #3922: restore six low-VA forwarder entries to compiler output

Component allocation: evm-rpc, Slice A; agent `bx_kg44v4m7_agent-4`.
Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `76617aac9a858e72533397ce3ea48051bebc2abd`.
New code is MIT. The existing pinned dependency sources retain their licenses.

## Bounded question and result

Can the six remaining Wave 1 placed-operand forwarder entries be restored to
unchanged committed Rust compiler bodies, with their relocation symbols checked?
Yes: six existing FDEs, 943 B, 804 raw-equal B, 37 relocation fields, zero
non-relocation differences. This removes 119 B of placed-operand raw-equal credit
(previously 923 B). **Zero new FDEs, zero new compared bytes.**

The named forwarder and Wave 2 test files passed on the base: 6 tests. The broader
`tests/test_evm_rpc*` suite passed all 74 tests. Thus no pre-existing red test was
reproduced. The issue found during triage was that the forwarder registry test
required placed-byte credit forbidden by rule (g). It now requires the original
compiler sources and relocation masks. Wave 1's original evidence is preserved.

Update: the registry has since made the Wave 1 placed bodies active again and keeps
each compiler row as `prior_candidate`. The registry test checks both, so the 119 B
reduction above describes this packet's comparison, not the current registry credit.

| Node #115 ELF VA | Length | Raw equal | Relocations |
| --- | ---: | ---: | ---: |
| 0x174d2a0 | 94 | 86 | 2 |
| 0x174d300 | 201 | 179 | 6 |
| 0x174de10 | 180 | 142 | 11 |
| 0x174e5d0 | 75 | 59 | 4 |
| 0x174e620 | 75 | 59 | 4 |
| 0x174e670 | 318 | 279 | 10 |

## Reproduce

From the repository root, with the locked crates already cached:

```sh
python3 research/work-items/RE-011-i3922-forwarder-compiler-restoration/verify.py
python3 research/work-items/RE-011-i3922-forwarder-compiler-restoration/verify.py --rebuild
python3 research/work-items/RE-011-i3922-forwarder-compiler-restoration/verify.py --negative-variant --build-dir work/agent4-triage/variant-target
python3 -m pytest -q tests/test_evm_rpc_i3922_forwarder_compiler_restoration_115.py tests/test_evm_rpc_i3922_forwarder_response_drops_115.py tests/test_evm_rpc_i3922_relocations_wave1_115.py tests/test_evm_rpc_i3922_relocations_wave2_115.py
```

The rebuild uses the committed Rust and Cargo.lock in
`../RE-011-i3922-forwarder-response-drops/harness/`: rustc 1.95.0, release,
ThinLTO, 256 codegen units, overflow checks. It builds offline without passing
Node bytes, addresses, link placement or patches to the compiler/linker. Every
selected object body must equal the corresponding slice of that packet's
`bodies.bin`. The ELF relocation types, addends, offsets **and symbols** are
rechecked. `--record --rebuild` writes metadata only, never candidate bytes.

`verify.py` requires exact, unique `.text` FDE extents and the target digest.
All normalization is restricted to the compiler's four-byte relocation fields.
`records.json` preserves every field and the per-FDE symbol/destination bijection.
These six windows have no referenced literal or jump-table relocations: each
symbol is a code symbol or GOT code reference. No masked-twin substitutions are
made. The two Extensions copies independently bind the same helper destinations.

## Controls and observations

- Mutating a non-relocation byte is rejected for each body.
- Mutating a recorded destination is rejected for each body.
- Giving two different destinations the same callee symbol is rejected by pytest.
- Removing the two exported HeaderMap helper functions and their call sites
  prevents the compiler from emitting the required outlined HeaderMap body;
  the negative source variant is rejected.
- An initial variant removed only the calls to the exported helpers. All six
  bodies remained identical: exported helper definitions still keep the drop
  outlined. Its original unsuccessful negative-control attempt is retained in
  `offline.log`; it is not counted as a rejecting control.
- The original 15-window verifier also rebuilt all bodies and relocation fields
  unchanged. `cargo test` builds this harness but contains zero Rust tests;
  it is not behavioral validation.

## Evidence and limits

`offline.log` holds the actual offline rebuild, controls and targeted test output.
`inputs.json` pins the reused source and original body/metadata files. This is a
registry correction and symbol-binding audit, not recovery of six new functions.
These are dependency drop bodies allocated to evm-rpc; dependency tagging remains.
The map binds direct/relative operand destinations. It does not prove complete
transitive callee behavior, runtime Bytes vtables, unwinding equivalence, or the
whole forwarder. No captured executable was run. No component gate changes.

The fetch completed at `a07ab7022`: `RE-011-i3922-send-raw-cancel` already
recovered the three small wrapper drops, the error converter, and the exchange
and request destructors. Do not duplicate them. A fresh registry check finds
`0x174db80..0x174db93` still unregistered: the retry-result destructor is the
next bounded question. Its error-tuple callee is already registered elsewhere.
