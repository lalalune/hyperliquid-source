# RE-010 #3920 · Identify the second Hip3State disabled_state JSON reader

Component dex-registry. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF analysis and fresh Rust compilation only. This resolves the
710-byte failure from [batch 6](../RE-007-node115-dex-registry-identity-batch-6/).
Its earlier 684-byte placement at 0x44a0eb0 and all helper credits stay
separate. No gate request.

## Reproduce

From the repository root with Python 3, pyelftools 0.33, rustc 1.95.0
and the locked offline inputs on Linux x86-64 run

~~~sh
p=research/work-items/RE-010-dex-disabled
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" >work/dex-disabled.log
cmp "$p/offline.log" work/dex-disabled.log
python3 -B research/work-items/RE-001-i3925-p01-unit-enum-json-2/packet.py --packet "$p" --verify
~~~

The [replay](replay.py) copies the MIT [unit enum harness](../RE-001-i3925-p01-unit-enum-json-2/harness/)
at ed9f433b74, tree 1d666dde48b717805639d03fb2adbbb3e0ccb90f,
to a temporary directory in work/. Cargo.toml and Cargo.lock stay
unchanged. It adds [state.rs](state.rs) and one serde_json::from_str
consumer. The single-field Hip3State is a probe for this entry point.
It does not model the parent record. Build flags are release, opt-level
3, ThinLTO, 16 codegen units, checked overflow, save-temps, and a
serde_json 1.0.152 path remap to the prefix in #115. Cargo uses
--offline --locked -j5. Neither the probe nor the captured executable
runs. Two fresh builds agreed on the [body](bodies.bin), [references](census.json),
[helper comparisons and unwind bytes](edges.json) and [log](offline.log).
The initial run used --write.

## Evidence

All addresses are ELF VAs. The [registered Hip3State reader](../RE-007-node115-dex-registry-identity-batch-10/)
at 0x1e53280..0x1e53df8 calls 0x2bc44a0 at 0x1e538b9 and 0x1e53add.
The object Deserialize symbol spans the same 710 bytes as the target
FDE at 0x1187f10, covering [0x2bc44a0, 0x2bc4766). CIE 0x103d604
and LSDA 0x26afcc agree after placement, including the 36-byte
exception table. The raw comparison gives 635/710 equal and 634/634
outside 19 four-byte RELA fields. No other bytes are masked.

The two variant_seed operands at +120 and +211 reach 0x1e204c0 and
0x1df0260. Both reach the same 199-byte visit_str at 0x2b954f0.
The four unit_variant calls share 0x1e3e7c0. All four helper bodies
qualify with CFI and exception checks in the same build. The
[previous codec evidence](../RE-007-hip3-disabled-state-codec-115/)
identified the four names. Here the 64-byte table at 0x644cbe8 has
four relative pointers to the exact strings Na, UserDisabled,
ValidatorDisabled and m, in that order. The visitor also matches both
16-byte constants and 17/17 length-dispatch entries.

The Expected vtables at 0x6423fa0 and 0x6424400 have no drop method,
size zero and alignment one. Their +24 methods at 0x2c7ccc0 and
0x26a1760 each match over 21/21 unmasked bytes with matching unwind
programs. They pass "variant identifier" at 0x7d08b6 and "unit" at
0x459e48 to the formatter. The formatter dispatch itself remains open.

## Limits and controls

The outer jump tables resolve 10/10 entries from 0x60925c and 5/5
from its second half at 0x609270. The reader references read.rs 570:9
and de.rs 1882:17. Operand destinations are taken from #115 and checked
against the source graph. This does not predict placement. The
comparison rejects every tested one-bit flip at the 634 unmasked
sites and omission of any single recorded field. Changing only the
wire name m to x leaves the outer decoder qualified but rejects the
visitor. Extent and outer bytes alone cannot identify this enum.

The common build still gives 207 bytes for peek_error at 0x1d75420
and error at 0x1d77b20 against 102 and 71. Error drop at 0x2c97880
gives 229 against 103. The seed parse_str slot at 0x64e08f8 reaches
0x5c56b60, 1,069 against 619. These helpers have separate comparisons
elsewhere. Transitive helper and vtable closure, the external unwind
runtime, the enclosing reader in this build and whole-node identity
remain open. Next compare the same entry points in a build retaining
the larger error-handling call graph.
