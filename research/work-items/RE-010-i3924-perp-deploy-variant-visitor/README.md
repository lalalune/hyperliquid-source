# Perp deploy action variant visitor (3 copies)

Issue 3924, worker action-dispatch-p01. Target: Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Question: which type owns the three 2,816 B functions at 0x2ba4e30, 0x444eb60 and 0x54711b0?

Observation: each is the serde-derived `visit_bytes` of the variant visitor of the perp deploy
action. The name table they pass to `unknown_variant` has 17 names. `setFeeScale` stores the same
index (9) as `setDeployerFees`, so the enum has 16 variants and one alias, in the order of
`crate/src/main.rs`. The result type is the MessagePack decoder result (Ok tag 9).

Result: the derive, built with serde 1.0.229, rmp-serde 1.3.0 and rustc 1.95.0 thin LTO, equals all
three functions outside the 7 linker relocation fields of each copy (8,448 B, 21 fields). Every
field destination was compared by content: the jump table, the 17 names, the import, and the callees
(`offline.log`, `records.json`). Target displacements were decoded to find those destinations and are
not in `bodies.bin`.

Inference: which of the two alias names is primary cannot be read from this function. The order here
follows the serialized name already used in `src/action-wire`.

Not established: the payload types. The visitor does not depend on them, and `crate/src/main.rs` uses
`u64` stand-ins. The surrounding enum decoder is not matched here.

Reproduce from the repository root:

    python3 research/work-items/RE-010-i3924-perp-deploy-variant-visitor/verify.py --build
    HL_REBUILD=1 python3 -m unittest tests.test_i3924_perp_deploy_visit_bytes_115

Cargo.lock pins serde 1.0.229, which is yanked on crates.io, as the earlier serde packets do.
