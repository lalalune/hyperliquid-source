# RE-002 · hyper-fork client connect future drops (three windows)

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and an offline Rust
rebuild. No captured binary is executed.

## Source and build

The harness is the one of [RE-002-i3929-p01-hyper-fork-client](../RE-002-i3929-p01-hyper-fork-client/README.md):
crates.io hyper 0.14.16 with the private patch of that packet (`harness/hyper-fork.patch`, applied by
`harness/setup.sh`), hyper-tls 0.5.0, h2 0.3.26, tokio 1.53.1, futures-util 0.3.31, rustc 1.95.0, ThinLTO
and save-temps. Only the codegen-units value of the probe crate changes. That packet listed these three FDEs
as matches on other part lists without registering them (its offline.log, run over all owners).

[match.py](match.py) is the matcher of that packet; this copy adds a label note when a callee differs.
[packet.json](packet.json) restricts it to the three starts below.

## Result

All three FDEs equal one compiled section outside the relocation fields ([census.json](census.json),
[offline.log](offline.log)):

| start | bytes | raw-equal | build | function | callees |
|---|---:|---:|---|---|---|
| 0x15d8e90 | 1,855 | 1,661 | codegen-units 3 | drop glue of a futures-util `TryFlatten` connect future of the hyper client | 45 equal, 10 differ, 4 not in build |
| 0x15dbcd0 | 70 | 58 | codegen-units 3 (also 28) | drop glue of the `tokio::task::spawn_inner` closure for the client connection `Map` future | 3 equal |
| 0x16cc370 | 2,119 | 1,879 | codegen-units 28 | drop glue of a futures-util `IntoFuture<hyper::common::lazy::Lazy<...>>` connect future | 59 equal, 3 differ, 6 not in build |

When a callee differs, the drop structure is the same but some field types are not the node ones, so the
label marks the window as a layout-equivalent representative type, like 0x16b7af0 in the source packet.
0x15dbcd0 has no differing callee. Three more 70-byte FDEs of the same shape (0x2aa8ab0, 0x2aa9190,
0x2aaa1e0) match the same body with two differing callees each; they are not registered here
(copies are left to the copy registration).

The windows are dependency code: component foundation, dependency vendored-crates.

Limits: the exact type arguments of 0x15d8e90 and 0x16cc370 are not recovered; no gate is claimed.

## Replay

    p=research/work-items/RE-002-node115-hyper-fork-connect-drops
    (cd $p && sha256sum -c MANIFEST.sha256)
    (cd $p && python3 -B match.py --packet .)
    python3 tests/test_hyper_fork_connect_drops_115.py

To rebuild, run harness/setup.sh, build harness/Cargo.toml with RUSTFLAGS set to "-C save-temps" once as
committed (codegen-units 3) and once with codegen-units 28 for hl_hf_probe, then run
match.py --generate with both deps directories and --packet pointing at this directory.
