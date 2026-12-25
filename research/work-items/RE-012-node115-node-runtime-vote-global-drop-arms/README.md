RE-012: node115 drop glue 0x4df9000 is drop_in_place::<VoteGlobalAction> (partial, 103/110 arms, not matched)
=============================================================================================================

Component: node-runtime part list (lane node-runtime-p02, issue 3927). Owner of the code: compiler-generated
drop glue (dependency rust-core) for the governance vote type `VoteGlobalAction`, whose derived `eq`/`cmp` are
registered under action-wire (RE-001-node115-alt-vote-ordering). No window is registered by this packet.
Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: neither the node nor the model is executed.

Observations (offline.log)
--------------------------

- `0x4df9000..0x4df9352` (850 B) reads the tag word at +0, subtracts 0x14 and maps values below 0x14 to
  variant 0x4d (77): a niche enum of 110 variants (jump table of 0x6e entries) whose dataful variant 77 holds an
  enum with 20 niche values in its first word. RE-009-node115-vtg-record-root records this function as the
  drop of the 0xf0-byte `P` element; RE-010-i3919-vote-dedup-sorted-iter calls it the key drop next to
  `VoteGlobalAction::eq`.
- `compare.py` builds the type library of RE-001-node115-alt-vote-ordering unchanged, with two additions in
  `model/`: the tikv-jemallocator 0.6.0 global allocator and a reference to `drop_in_place::<VoteGlobalAction>`.
  rustc 1.95.0, thin LTO, release profile. The model drop has the same tag arithmetic, the same 110-entry table
  and the same variant-to-arm mapping.
- Walking each arm (normalized: addresses of 4+ hex digits replaced), 103 of 110 arms are equal. The model is
  759 B against 850 B. Differing arms: 42, 54, 80, 93, 94, 96, 101.
- Control: without jemalloc (system `free`, no size argument) only 84/110 arms are equal (26 differ), so the
  node frees with the sized jemalloc call (`rdx = 0` flags, size in `rsi`). Control: codegen-units 1 gives
  the same 103/110 and the same differing set (727 B).

Inferences
----------

- Arms 54/101 (`Ff_`, `Hhh_`: `Option<Text>`), 80 (`HH`) and 96 (`Aaa_`: `Option<Duration>` fields): the node
  tests the String capacity against the single niche `isize::MIN` and against 0 separately (`neg; jo; jb`),
  the model folds both into one signed test (`test; jle`), which needs range metadata [0, MIN] on the load. The
  `Option<UnvalidatedString>` arms 64-68 are folded in both. So the node optimizes these Option fields without
  that range information; the type or the inlining order of their drops differs from the library.
- Arm 94 (`YY(Option<ValidatorL1VoteAction>)`): the node inlines the Option check (`cmp [rdi+8], MIN|0x14`)
  and tail-calls an out-of-line `ValidatorL1VoteAction` drop (0x4dfaa10, 6-entry table). The model tail-calls an
  out-of-line `Option<ValidatorL1VoteAction>` drop that inlines the inner drop. An inlining difference.
- Arms 42/93 (two Strings) differ only in block order after the second test (`je` against `jne`).
- The same pattern (an Option<String> check folded differently) blocked RE-012-node115-node-runtime-revm-evm-drop-layout.

Unknowns / next steps
---------------------

- Which source shape gives the unfolded Option checks. Exploratory builds not logged here (and so not claimed as
  evidence): codegen units 4/64/256, moving the newtypes into `base-types` or into submodules, giving the
  `ValidatorL1VoteAction` drop three extra callers, `Option<String>` in place of `Option<Text>`. None changed the
  differing arm set. Next: the codegen-unit simulator of RE-012-node115-tcp-write-polls with the drop placed in a
  crate downstream of the type library, as in the node.

Reproduce: `python3 research/work-items/RE-012-node115-node-runtime-vote-global-drop-arms/compare.py DIR`
(add `--system-alloc` or `--cg 1` for the controls). Needs cargo with rustc 1.95.0 and crates.io access for
the locked tikv-jemallocator 0.6.0.
