# RE-001: node #115 drop glue of the fam-a state type library

- Component: foundation (research allocation), dependency `rust-core` (compiler-generated `drop_in_place`)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: partial. Byte comparison of complete functions outside relocation fields, with a check of every field. No gate is requested.

## Question

`RE-001-node115-state-type-drop-glue` compiled the drop glue of the state type library of `RE-008-alt-spot-evm-outcome`. There `Vec<Entry<BookOrder<_>>>` frees 0x108-byte slots. The node has 25 copies of a 167-byte vector drop with 0x110-byte slots that it did not match. The library of `RE-008-fam-a-order-decoders` declares `OrderCore::sz` as `Option<M::Sz>` and `BookOrder::priority_rate` as `Option<PriorityRate>` (and differs in a few other book fields), and its decoders match the node. Does rustc 1.95.0 produce more of the node drop glue from that library?

## Method

The tools are the ones of `RE-001-node115-state-type-drop-glue` (`gen.py`, `typelib.py`, `match.py`, `relobj.py`, `relnode.py`, `build.sh`, `harness/a`, `harness/b`, `harness/k`, `harness/u`). Only the library and the window ids changed:

- `harness/l` is the type library of `RE-008-fam-a-order-decoders/state/l` (crate `fam_a_decode`, which `harness/k` imports under the name `alt_state_decode`).
- As in the earlier packet, the module `spot_evm` and the aliases `AddressVotes`, `votes::Un` and `votes::SideNames` are made public so that `gen.py` can name the types.
- `harness/Cargo.toml` adds the `itoa`, `memchr`, `serde_json` 1.0.152 and `zmij` path patches of that library.
- `match.py` writes the shard `research/byte-windows/rust-core-fam-a-type-drop-glue.json` with ids `node115-fama-drop-*`. `starts.txt` is the function list of part rust-core-p01.

`gen.py` writes 1,106 type expressions to `harness/k/src/kinds.rs`. `match.py` compares the post-ThinLTO bodies with every `.text` FDE that has no registered window (acceptance rules in its docstring). Windows of the earlier packet are registered, so they appear only among the controls. Relocation values are read from the target and checked. They are never written into the compiled bodies, so the raw-equal count excludes them.

## Result

All numbers are in `offline.log` and `windows.json`.

| Measure | Value |
| --- | ---: |
| Drop functions compiled | 8,596 |
| Already registered windows that the bodies reproduce (controls, no credit) | 7,436 |
| New windows | 1 |
| Bytes | 205 |
| Raw-equal bytes | 171 |
| Windows / bytes with no contradicted callee | 1 / 205 |
| Windows / bytes with a callee that differs | 0 / 0 |
| Distinct compiled bodies | 1 |

Before this packet landed, rust-core part p02 registered drop glue of `BookOrder`, `Vec<Entry<BookOrder>>` (the 25 copies of 167 bytes) and related `Result` types from its own compiled build (shards `dep-rust-core-02.json` and `rust-core-p02-state-drops.json`). This build reproduces those extents as well; they are counted only among the controls, with no credit. The one new window is `drop_in_place::<votes::UnvalidatedTemplateInstance>` at 0x1c5f740 (205 bytes).

## Limits

- 0 fields that address a relative jump table are counted as unverified: the table entries were not compared.
- Type names are the harness names. The library type is the one of RE-008-fam-a-order-decoders; the node type name is not known.
- The link step fails because the allocator functions are only declared. The comparison uses the compiler objects, not a linked program.
