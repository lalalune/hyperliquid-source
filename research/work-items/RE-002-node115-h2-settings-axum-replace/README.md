# RE-002 node #115: h2 `Settings::poll_send`, axum `PathRouter::replace_endpoint` and one anyhow drop

- Component: `foundation` (dependency code, `vendored-crates`). No first-party credit, no gate.
- Target: node #115, Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Question: do published crates at the versions of the node, linked in one ThinLTO program, give these three complete functions?

**Result.** Yes. Three functions compiled with Rust 1.95.0 equal three complete `.eh_frame` FDEs (7,706 bytes):

| Extent | Bytes | Function | Build |
| --- | ---: | --- | --- |
| `0x24a2190..0x24a33f4` | 4,708 | h2 0.3.26 `proto::settings::Settings::poll_send` | `h1-5-16` |
| `0x2a8f060..0x2a8faea` | 2,698 | axum 0.6.20 `routing::path_router::PathRouter::replace_endpoint` | `h2-28-16` |
| `0x29f12b0..0x29f13dc` | 300 | anyhow 1.0.86 `drop_in_place<ErrorImpl<hyper::error::Error>>` | `h2-2-16` |

## Observations

- Every byte outside a relocation field, each exception table, all 30 referenced constants and all 19 panic locations are equal. All
  200 relocation fields resolve without a contradiction (139 local destinations, 12 imports). `records.json` has each operand.
- `RE-002-node115-hyper-fork-unit-sweep` reports 1,600 and 2,381 bytes for its builds of `poll_send`. The size follows the
  codegen units of the driver crate: with five units the callees are inlined as in the node. The build name is
  `<axum feature>-<driver units>-<library units>`.
- No single number of units gives all three functions, so the unit layout of the node is **not** reproduced. Each window is a separate
  function-level match.

## Method and controls

`rebuild.py --build` compiles the harness for the three names in `packet.json` and never runs it. `--write` compares every function of at least
100 bytes with every free FDE of the same length; harness functions and first-party paths are excluded. One source symbol must have
one destination inside a function. Two builds from empty directories give the same `records.json` and `bodies.bin`.

The tests also reject one changed byte, one changed exception table byte, another panic line, another constant and a second destination for
one symbol. Negative control: each function is compared in all three builds, and `poll_send` and `replace_endpoint` are equal in only one
of them (`offline.log`).

## Unknowns

- The router state and body types are stand-ins of the harness (`Arc<String>`, `hyper::Body`); the code of `replace_endpoint` does not name them.
- Whether the node calls these functions from the same callers is not examined here.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-h2-settings-axum-replace/rebuild.py --build "$TMPDIR/A"   # needs the crates.io cache
python3 -B research/work-items/RE-002-node115-h2-settings-axum-replace/rebuild.py --write "$TMPDIR/A"
python3 -B research/work-items/RE-002-node115-h2-settings-axum-replace/rebuild.py
python3 -B -m unittest tests.test_node115_h2_settings_axum_replace
```
