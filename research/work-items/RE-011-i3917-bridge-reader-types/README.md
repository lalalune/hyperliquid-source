# RE-011 #3917: bridge readers compiled with the bridge's own types

Target: node #115 only (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), read as data, never run.

The registered source of these functions had the right code but another element type, so operands that lead to the type
name were filled with an address whose text the build did not contain. Here the type is the one that #115 names.

| functions | build | type |
| --- | --- | --- |
| 0x208da10 0x20d0090 0x3a346d0 0x3a8a1f0 0x571d250 | `RE-002-node115-deps-wave-deployments` with serde_json 1.0.152, 2 codegen units | BridgeValidatorSet, profiles read through `TryFrom<String>` |
| 0x47daad0 | `RE-008-alt-spot-evm-outcome/harness`, `BuilderShare` renamed to `UserAndNonce` (5 places) | UserAndNonce |

Both are ordinary release builds with rustc 1.95.0: no added pass, no edited library. That harness locks serde_json 1.0.157, which
the panic Locations of #115 contradict; the script changes the staged copy to 1.0.152 (`builds.json`). The code of the five
readers is the same with both releases. `vendored.py` compares every vendored library with the published archive: all `.rs`
files are equal; const-hex 1.20.0 and cpufeatures 0.3.1 differ in `Cargo.toml` only,
and rustc-hash 2.1.1, which 0x47daad0 does not use, has no archive here. The 2 units are given by
`CARGO_PROFILE_RELEASE_CODEGEN_UNITS`; with 4 units (and serde_json 1.0.157) the five readers are the same, with 8 and 16 they are not.
The first harness marks its own `try_from` with `#[inline(never)]`: in #115 it is a separate function (0x3b2c7e0),
which the readers call through a pointer slot.

`compiled.json` holds what the compiler wrote, `placed.bin` the same bodies with relocation fields filled.
Each field in `comparison.json` states its ground: `content` (the compiled constant equals the bytes of #115), `shape`
(the constant also holds pointers to code or objects, only the plain bytes were compared) or `read` (the destination
was only read from #115). In all, 58 fields have equal content, 28 equal shape and 273 were only read. No instruction byte comes from #115. Code outside relocation fields and the unwind records are equal.

    python3 -B rebuild.py --check        # recompute the comparison
    python3 -B rebuild.py --self-test    # corrupted inputs must be refused
    python3 -B rebuild.py --build DIR    # both builds, compared with compiled.json
    python3 -B vendored.py MANIFEST...   # libraries against the published archives

One limit of `shape`: the operand at 0x47daad0+301 leads to a vtable (0x649aa38) whose plain words are equal; its `fmt` reads an 18-byte text
at 0x7d0f05 in #115, and the text of the compiled one was not compared.

The former registry rows stay in `prior_candidate`. Owners are unchanged.

Not solved: the callees 0x3968880 (897 bytes) and 0x396d0a0 (1,035 bytes) stay without a window. The same source gives
898/1,020 bytes (8 and 16 units) or 884/1,045 bytes (2 and 4 units). #115 passes the String to `try_from` straight from the result
slot, the builds copy it first.
