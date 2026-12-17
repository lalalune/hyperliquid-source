RE-015 (issue 3909): node 115 action-wire error message helper 0x25f77a0
==========================================================================

Status: **partial identity packet, relocation-qualified match of one function (586 B)**. It closes no gate.
The function was found in the constants STATIC_CONFIG consumer census (it forces STATIC_CONFIG through the shared
force vtable 0x6411220). The window is attributed to **action-wire**, because the enum it describes is the action-wire
error type whose Display (0x46ef710, 418 tags) is registered under action-wire. It gives no constants credit.

Target: `artifacts/node/115/hl-node`, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only. The node binary is never executed.

Result
------

| node FDE | size | result |
|---|---|---|
| 0x25f77a0..0x25f79ea | 586 B | **relocation-qualified**: `ours.bin` (harness link with `--emit-relocs`) is raw-equal at 490/586 B; every other byte lies inside one of the 24 linker-emitted `.rela.text` fields (GOTPCREL 9, PC32 2, PLT32 4). Newly registered: `node115-action-wire-error-describe-25f77a0` in `research/byte-windows/fp-action-wire.json` |
| 0x46de430, 0x4e4c690 | 586 B each | twins, **not credited**: relocation-qualified against the same `ours.bin` with equal jump-table targets, but their String `fmt::Write` and Debug vtables point at other per-CGU copies of those methods (rule h) |

Reconstructed source (`harness/msgs/src/lib.rs`, arms abbreviated):

    pub fn describe(e: &ErrorCode, flag: bool) -> String {
        let (s, check) = match e {
            /* 183 tags */ => (e.to_string(), false),
            /* 168 tags */ => (e.to_string(), flag),
            /* 67 tags  */ => (format!("Unexpected error (code={})", e.code()), true),
        };
        if check { LazyLock::force(&STATIC_CONFIG); }
        s
    }

Observations (verify.py output in offline.log, records.json)
-------------------------------------------------------------

- Entry: `movzx ecx, word [rsi]` indexes the 418-entry jump table 0x5f0510. Its entries go to three arms, and
  `verify.py` checks that every entry has the same target offset as the harness table built from the committed
  match. Tag classes are in `harness/msgs/src/lib.rs`.
- Arms 1 and 2 are the inlined `ToString`: Formatter flags 0x60000020, String writer vtable 0x6433078,
  `<E as Display>::fmt` through GOT 0x64e28a0 -> 0x46ef710 (registered action-wire error Display), and on error
  `unwrap_failed` (GOT -> 0x1680c30) with the 55-byte literal at 0x5f218f.
- Arm 3 calls GOT 0x64e5fa8 -> 0x46f3210, a 14-B table lookup (`movzx eax, word [rdi]; mov eax, [table + rax*4]`).
  Outside its table field it equals the harness `ErrorCode::code`. It then formats with template 0x449bd4
  (`Unexpected error (code={})`, 27 B equal) through `<u32 as Display>` 0x1688a20 and `format_inner` 0x141e3a0.
- Arm 1 returns without touching STATIC_CONFIG. Arm 2 forces it only when the bool argument (edx) is set. Arm 3
  always forces it. The forced value is never read: the force is the only side effect left after optimization.

Inferences (not proven by bytes alone)
--------------------------------------

- The enum is a fieldless or field-carrying `u16`-tagged enum. The harness uses `#[repr(u16)]` unit variants;
  payloads do not reach this function, which only reads the tag and passes `&self` on.
- The force with an unused result most likely comes from a STATIC_CONFIG read whose only consumer was optimized away
  (for example a statically disabled log or a field compare with equal arms). The exact original statement is unknown.
  `LazyLock::force` and `let _c = &*STATIC_CONFIG` both compile to the same bytes.
- Names (`describe`, `ErrorCode`, `code`, `flag`) are ours.

Unknowns
--------

- The meaning of `flag` and which callers pass it. The real names of the three tag classes.
- Why three CGU copies exist (generic or `#[inline]` in the original crate).
- This harness uses synthetic codes. The [public-code comparison](../RE-010-i3912-action-public-codes/README.md)
  separately reproduces the 418 values and registers `0x46f3210`. The verifier preserves the instruction
  comparison here, follows the LEA to `0x7de728` and checks all 1,672 bytes against the Rust match table.
  The original negative result in [offline.log](offline.log) predates that comparison.

Reproduce
---------

    python3 research/work-items/RE-015-node115-action-error-describe/verify.py --check   (no compiler needed)
    python3 research/work-items/RE-015-node115-action-error-describe/verify.py --build   (cargo +1.95.0 --offline --locked)
    python3 -m pytest -q tests/test_action_wire_error_describe_115.py

`--build` compiles `harness/` (ThinLTO, tikv-jemallocator, `global_constants` from
`RE-015-node115-constants-cgu-order/harness`) with `-C link-arg=-Wl,--emit-relocs`. It writes `ours.bin` and
`ours.json` (relocations, harness jump-table offsets, referenced literals, the `code()` body).
`python3 tools/byte_window_overlaps.py` printed nothing (offline.log).
