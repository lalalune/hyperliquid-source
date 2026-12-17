RE-001-i3925-vaults-mode-enum-json: node 115 serde_json Serialize of the e/x/d unit enum (three FDEs)
====================================================================================================

- Component: `vaults` (issue 3925). Target: Linux x86-64 hl-node 115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs.
- Static analysis only; no captured program was executed, no network access to Hyperliquid.
- Source: independent MIT Rust in `harness/` (serde 1.0.229, serde_json 1.0.154, tikv-jemallocator 0.6.0,
  rustc 1.95.0, opt-level 3, overflow checks, thin LTO). `M` and `Cfg` are our names; the variant
  names `e`, `x`, `d` and the keys `m`, `half_life`, `max_slippage`, `max_n_depositors` are the literals the
  target bodies reference.

Result
------

Three complete `.text` FDEs, 903 B, newly registered (no registered window overlapped them before this
packet). **Relocation-qualified, not raw-equal**: 8 relocation fields (32 B) per window, 0 non-relocation
differences.

| Window | Size | Caller window (registered, vaults) | Other rel32 site into it (unregistered) |
| --- | ---: | --- | --- |
| `0x2bc5ac0` | 301 B | `0x2bc6fd0` (call at `0x2bc7074`) | `0x25b5fe2` |
| `0x44a2430` | 301 B | `0x44a3bd0` (call at `0x44a3c74`) | `0x4732453` |
| `0x54a0510` | 301 B | `0x54a1170` (call at `0x54a1214`) | `0x507c4c2` |

Evidence (observations; every number is in `offline.log`)
-------------------------------------------------------

- `verify.py --rebuild` rebuilds the harness and finds one `<M as Serialize>::serialize` body of 301 B for
  the `serde_json` `Vec<u8>` writer. It writes `"`, calls `format_escaped_str_contents` with the one-byte
  variant name, and writes `"`, with an inline `RawVec` grow path for each quote.
- The masked body (relocation fields ignored) occurs at six `.text` FDEs of exactly 301 B:
  `0x27513e0`, `0x2bc5ac0`, `0x4207110`, `0x44a2430`, `0x4d72960`, `0x54a0510`.
- Literal check: at `0x2bc5ac0`, `0x44a2430` and `0x54a0510` the three `.rodata` relocations point at bytes
  equal to the rebuilt literals (`x` for tag 1, `e` for tag 0, `d` for tag 2). At `0x27513e0`, `0x4207110`
  and `0x4d72960` they point at `a`, `e`, `d`: a different enum with the same code shape. Only the first
  three are claimed and registered.
- In each claimed window every relocation symbol (with addend) resolves to one target address.
- Negative controls per window: 269/269 single-bit flips outside relocation fields rejected, 8/8 relocation
  fields shifted by +8 rejected, the truncated body rejected.
- `0x44a3bd0` writes key `m` (1 B literal at `0x7d0c10`), calls `0x44a2430`, then serializes
  `half_life`, `max_slippage` and `max_n_depositors`.

Inferences
----------

1. The three windows are three codegen copies of one `Serialize` impl for one three-variant unit enum
   (variants serialized as `e`, `x`, `d`), each called by a registered vaults struct serializer under key
   `m`. Upstream type and variant names are unknown.
2. The harness needs another `serde_json` string writer (`collect_str`, struct `Other`) so that
   `format_escaped_str_contents` stays out of line, as in the target; without it rustc inlines that
   function into `format_escaped_str` and the enum body has a different shape (not logged here).
3. The `e`/`a`/`d` enum (`0x27513e0`, `0x4207110`, `0x4d72960`) is not attributed to vaults by this packet.

Unknowns
--------

Upstream names; the field types of the parent struct (the parents were registered by an earlier packet);
the unregistered second callers listed above.

Reproduce
---------

    python3 research/work-items/RE-001-i3925-vaults-mode-enum-json/verify.py            # committed bytes
    python3 research/work-items/RE-001-i3925-vaults-mode-enum-json/verify.py --rebuild  # needs rustc 1.95.0
    python3 research/work-items/RE-001-i3925-vaults-mode-enum-json/register.py          # idempotent
    python3 -m unittest tests.test_vaults_i3925_mode_enum_json_115
