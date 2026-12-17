# RE-010 #3924 • Router CWithdraw arm: source forms vs result-slot lifetime

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Targets: direct router 0x2bdbaa0 (4293 B) and timed router 0x55f99b0
(4297 B), the CWithdraw arm (direct 0x2bdc394..0x2bdc412). Static analysis
and synthetic Rust only. This packet **narrows** the CWithdraw residue left
by ../variants.py. It registers no window, matches no bytes, requests no
gate and does not change src/action-dispatch/src/dispatch.rs.

## Replay from repository root

~~~sh
q=research/work-items/RE-010-node115-dispatch-switches/frame-layout/withdraw-forms
python3 -B "$q/forms.py"
cd "$q" && sha256sum -c MANIFEST.sha256
~~~

forms.py rewrites forms.json; offline.log is its stdout preceded by the
command line. Two consecutive runs gave the same forms.json digest. Needs
rustc 1.95.0 (the compiler named in the target .comment section),
Capstone 5 and pyelftools. Per-form Rust behaviour tests are not run
(compile and compare only).

## Method

Start from the owned_key_folds step of ../variants.py (3 hunks per router,
frame 0x118). Replace only the CWithdraw arm (18 forms, two also change
the stand-in Error type in ../../slots.rs), build roots.rs with the
packet flags (one extra diagnostic row, match_no_mir_gvn, builds the
match form with RUSTC_BOOTSTRAP=1 -Zmir-enable-passes=-GVN and legacy
symbol mangling; it is not a candidate build), compare both routers with ../variants.py compare() (exact
operands except RIP displacements and call/branch targets), and read the
LLVM IR emitted by the same rustc call: for the sret slot passed to
cwithdraw in each router, record whether llvm.lifetime.start/end exist.

## Observations (offline.log, forms.json)

| forms | direct bytes | shape-equal | hunks | frame | result slot markers |
|---|---|---|---|---|---|
| fold_call, arg_helper, call_helper | 4179 | 991/1010 | 3 | 0x118 | start+end |
| match, let_match, err_first, if_let, match_error_drop, match_error_cell | 4317 | 994/1010 | 12 | 0x198 | none |
| is_ok, at_binding, ref_scrutinee, map_or_else, reassign | 4297 | 992/1010 | 4 | 0x118 | start+end |
| err_option, zst_ok, fold_if | 4298/4308 | 990/1010 | 5 | 0x118 | start+end |
| if_value | 4570 | 985/1010 | 9 | 0x178 | start+end |
| match_no_mir_gvn (diagnostic) | 4297 | 992/1010 | 4 | 0x118 | start+end |

Timed router rows follow the same pattern (+4 bytes, same hunk counts).

- Every form whose CWithdraw path keeps the target control flow (Ok jumps
  to the shared tag-0xe store, Err copies the 112-byte result and stores
  tag 0xf inline, direct 0x2bdc3a2..0x2bdc40d) has a result slot with no
  lifetime markers. That slot gets its own frame area (0x198 instead of
  0x118); the target uses [rsp].
- Every form whose slot keeps its markers reaches frame 0x118 but either
  joins the shared fold block (3 hunks) or splits the Err copy into a
  2-byte tag and 110 bytes (4-5 hunks).
- Error drop glue and a non-Freeze (Cell) Error payload change nothing.

## Inferences

- The marker loss comes from MIR GVN. rustc 1.95.0
  compiler/rustc_mir_transform/src/gvn.rs runs StorageRemover on every
  local it reuses, and GVN reuses the scrutinee when it rebuilds
  Err(e) as the whole result. The match_no_mir_gvn row (same source as
  match, GVN disabled) keeps the markers, frame 0x118 and the is_ok shape. ../lifetime_probe.py already showed that adding the
  markers by hand to the match-form IR gives the target CWithdraw code.
- So the original source either keeps a whole-result reuse without that
  storage removal (no such form found here), or it is shaped differently
  from this model per-arm fold (for example one fold after the outer
  match, with the CWithdraw and SendToEvmWithData blocks coming from
  machine tail duplication). Unknown which.

## Not claimed

No byte window, no extent change, no gate. The two routers remain
extent-mismatch in research/byte-windows.json.
