RE-015 (issue 3909): node #115 STATIC_CONFIG consumer 0x38d8100, the periodic ABCI state path
==============================================================================================

Status: **partial identity packet**. It relocation-qualifies one function (315 B): 257 B raw-equal, the other
58 B inside 15 linker-emitted relocation fields. It does not close any gate. The window is attributed to the
**abci** component (see Credit), not to constants.

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. The node binary is never executed.

Result
------

| node FDE | size | result |
|---|---|---|
| 0x38d8100..0x38d823b | 315 B | **relocation-qualified**: the harness function (`ours.bin`, linked with `--emit-relocs`) is raw-equal at 257/315 B; all 58 differing bytes lie inside the 15 `.rela.text` fields (GOTPCREL 9, PC32 2, PLT32 4) the linker emitted for it. All 17 rip/branch operands (15 relocated + 2 internal branches) are identified independently against the node |
| 0x38d8240..0x38d8416 (caller) | 470 B | **not matched**: the committed best candidate is 501 B, with 221 positionally equal masked bytes. Recorded as a negative result (this packet's candidate). Later matched, relocation-qualified 379/470, in `RE-015-node115-periodic-abci-statuses-caller` |

Reconstructed source (`harness/abci_paths/src/lib.rs`):

    pub const PERIODIC_ABCI_STATES: &str = "periodic_abci_states";
    pub fn periodic_abci_state_path(height: u64, day: Day) -> String {
        format!("{}/{}/{}.rmp", format!("{}/data/{}", STATIC_CONFIG.cham_dir, PERIODIC_ABCI_STATES), day, height)
    }

Observations (from `offline.log` and `records.json`)
----------------------------------------------------

- The function forces STATIC_CONFIG (GOT 0x64e0918, RELATIVE to 0x64f06c0) and reads `cham_dir` at +0x18.
  The cold path calls `Once::call` with vtable 0x646ea50 and the once.rs Location 0x646ea38 (line 219, column 20).
  Vtable 0x646ea50 is one of the crate-local force vtables listed in `RE-015-node115-static-config-force-instances`.
- Template 0x448b77 is `{}/data/{}`. Template 0x432d1a is `{}/{}/{}.rmp`.
  The `&str` static at 0x646e9f0 points at `periodic_abci_states` (length 20).
- The second argument goes through GOT 0x64e0b68 to 0x150ce90, the registered `Day` Display (foundation, `src/node115-base/src/liner_date.rs`).
  The third goes through GOT 0x64e0a98 to 0x1689420, `<u64 as Display>::fmt`.
- The two local Display helpers, 0x37be6f0 (`String`) and 0x46dd7f0 (`&str`), are equal to the harness copies modulo one rip field each.
  Both were already registered by other lanes and get no credit here.
- Frees go through `_rjem_sdallocx` (GOT 0x64df4a0 to 0x635de30). Unwinding goes through PLT 0x63f0a50, `_Unwind_Resume`.
- Caller 0x38d8240 calls 0x38d8100 through GOT 0x64e9568. It computes `Utc::now().naive_local().date()`,
  which panics with the chrono message `Local time out of range for NaiveDateTime`.
  It returns `(state_path, format!("{}/{}/{}", data_dir("periodic_abci_state_statuses"), Day(date), height))`.

Inferences (not proven by bytes alone)
--------------------------------------

- The name is a `const` (or another promotable constant) passed directly to `format!`. A `&str` parameter
  produces a stack copy instead of the static 0x646e9f0.
- The parameter is typed `Day`. A `NaiveDate` parameter wrapped inside the body keeps the date in `ebp`;
  the node instead spills `edx` to its own stack slot at entry.
- 0x38d8100 lives in a different crate from its caller: the call goes through the GOT, and the node keeps the
  sret `mov rax, rbx` return. Built inside the same binary crate, ThinLTO internalised the function and dropped that return.
- The harness crate names (`abci_paths`, `liner_date`) are placeholders. The node symbols are stripped.

Unknowns
--------

- The exact shape of the caller 0x38d8240. Other attempted shapes, run in a scratch harness and not committed, scored lower than the committed candidate.
- Which crate owns 0x38d8100 in the node.

Reproduce
---------

    python3 research/work-items/RE-015-node115-periodic-abci-state-path/verify.py --check   # no compiler needed
    python3 research/work-items/RE-015-node115-periodic-abci-state-path/verify.py --build   # cargo +1.95.0 --offline --locked
    python3 -m unittest tests/test_constants_periodic_abci_state_path_115.py

`--build` compiles `harness/`, a ThinLTO + tikv-jemallocator workspace. It reuses `global_constants` from
`RE-015-node115-constants-cgu-order/harness` and chrono from `src/node115-base/vendor`. It then extracts
`ours.bin`, `ours_caller.bin` and `ours.json` (the operand table, with harness symbol names and data bytes).
`--build` links with `-C link-arg=-Wl,--emit-relocs` and stores the function's `.rela.text` records in `ours.json`.
`--check` recomputes `records.json` (operand checks, `relocations`, raw-equal count via `tools/byte_progress.compare`)
from the node and the committed `ours.*` files.

Audit follow-up (2026-12-17)
----------------------------

An earlier version credited `linked.bin`: `ours.bin` with every operand field overwritten by the node's own
displacement. Those 58 bytes came from #115, not from a build, so the raw-equal credit was inflated. `linked.bin`
is removed. The window now uses `ours.bin` as its source with the harness relocation records
(`records.json` pointer `relocations`), so the catalogue counts 257 raw-equal bytes and the window as relocation-qualified.

Credit
------

One window: `node115-abci-periodic-abci-state-path-38d8100` (315 B, relocation-qualified, 257 B raw-equal) in
`research/byte-windows/fp-abci.json`. It was first registered as `node115-constants-...` under constants. The audit
showed it is not constants code: its `Once::call` force vtable 0x646ea50 is one of the 14 copies outside the
constants CGU (the constants-CGU copy is 0x6411220). The function builds the periodic ABCI state checkpoint path
(`RE-017-node115-periodic-capture-layout`), so it is attributed to abci (block execution, checkpoint handoff). That
attribution is an inference from behavior; crate ownership in the node is still unknown. It is not constants credit. `python3 tools/byte_window_overlaps.py` printed nothing (see offline.log). Callees and helpers were already registered and are not credited.
