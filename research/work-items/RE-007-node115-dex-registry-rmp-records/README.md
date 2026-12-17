RE-007-node115-dex-registry-rmp-records
=======================================

Issue 3920. Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Two serde record writers match outside their relocation fields. Both are plain serde derives run through
rmp_serde::to_vec (rmp 0.8.14, rmp-serde 1.3.0, serde 1.0.229, chrono 0.4.38, rustc 1.95.0, cargo release, ThinLTO).

| FDE | record | component | bytes | raw-equal | relocation bytes |
| --- | --- | --- | --- | --- | --- |
| 0x44a1410..0x44a1652 | Hip3DeployerFeeState { df: { fs, gm }, lct } | dex-registry | 578 | 502 | 76 |
| 0x44a38a0..0x44a3bc4 | Hip3BackstopLiquidatorParams { m, half_life, max_slippage, max_n_depositors } | vaults | 804 | 728 | 76 |

Observations
------------
- The runtime named flag (serializer +0xb) selects map or array headers. Keys come from .rodata: df, fs, gm, lct and
  m, half_life, max_slippage, max_n_depositors. verify.py compares every key literal held in the probe object with
  the bytes the target operand points at. The three growth mode names are external symbols in the object and are not
  covered by that check; the target operands point at disabled, enabled and blocked, read by hand.
- gm is enabled (0), disabled (1) or blocked. m is e (0), x (1) or d. lct is an optional date and time written as text.
- All code operands land on one function per helper: write_map_len, write_array_len, write_str, write_uint,
  serialize_f64 (0x4199450), serialize_unit, collect_str, and the two Vec growth functions (records.json).
- The second record is called from the value writer of a three-letter key (0x3d2efd0). The target has the text
  'struct Hip3BackstopLiquidatorParams with ...'. Three other writers of the same four keys are registered under
  vaults, so this one is too.

Codegen control
---------------
rmp-serde serialize_f64 carries an added inline(never) in the probe (specs.json, patches), because the target calls it
out of line. Without it neither body matches (offline.log, control 'no inline control'). The earlier dex-registry
harness linked rmp 0.8.15. The probe keeps the other registry records of that harness: they give the shared helpers
more than one caller.

Unknown: field types beyond width and encoding, and the Rust name of the first record's owner module.

Check
-----
    python3 verify.py             (committed bodies, operands, literals, every single-byte change rejected)
    python3 verify.py --rebuild   (compile again, require the same bodies, run the control)

Licence: MIT. No node binary was executed.
