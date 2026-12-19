# RE-005: which codegen units hold node #115's `serialize_entry::<str, str>` (0x41b1ac0) and its callees

- Component ID: RE-005 action wire format (issue #3912). This answers the "Next question" of
  [RE-005-node115-serialize-entry-capture-replay](../RE-005-node115-serialize-entry-capture-replay/README.md):
  does rustc's name order hold around 0x41b1ac0–0x41c6610, and is there a third route that gives
  serialize_entry's unit a `captures(none)` writer on `rmp::encode::write_str::<Vec<u8>>`?
- Target release and full SHA-256: node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, at `artifacts/node/115/hl-node`.
- Source and reference:
  - rustc 1.95.0 (59807616e 2026-04-14) with its LLVM 22.1.2; the node's `.comment` names the same rustc and LLD.
  - The capture-replay packet: the R1 body of 0x41b1ac0 (SHA-256 `ff681618…`) and `ir_probe.py`, which reads
    bitcode through the toolchain's own libLLVM.
  - The dispatch packet RE-005-node115-action-serialize-dispatch: `Node`, `parse_object` and `is_visit_u8`.
  - The RE-010-alt-action-serializers harness, unchanged, with its Cargo.lock and `separate-unit` feature.
  - Region labels come from the windows registry at main `9ec5f3d02e`.
- Claim status:
  - Observations: the probe's emission order, the node's FDE extents, call targets and register flow, the two
    default `visit_u8` bodies, the identical-body counts, and the RE-010 build's IR rows.
  - Inference: the unit boundaries, which rest on premise 1 (name order inside a unit) and premise 2 (LLD keeps
    an object's sections together in input order).
  - Unresolved: how node #115's build gave serialize_entry its 219 B form.
- Scope included: 0x41b1ac0, both write_str bodies (0x41c6110, 0x41c6610), their direct callees to_u8
  (0x3d52310), finish_grow (0x43bd550) and do_reserve_and_handle (0x43bd910), the two default `visit_u8`
  bodies 0x41c5410 and 0x41c69b0, and the 153 labelled FDEs between 0x41b0960 and 0x41c69b0.
- Scope excluded: no byte window and no progress gate. The windows named here are already registered by
  other packets. ReassessFees 0x46d72c0 stays a separate gap of the dispatch packet.

## Reproduce

From the repository root on Linux x86-64 with rustup toolchain 1.95.0, offline. Nothing executes the node.

```sh
p=research/work-items/RE-005-node115-serialize-entry-unit-order
python3 $p/verify.py                                   # static checks against node #115
python3 $p/verify.py --probe                           # + compile ordprobe.rs, check the emission order
python3 $p/verify.py --re010 work/re005-unit-order/re010-sep4   # + build RE-010's `wide` binary, re-derive IR rows
python3 $p/verify.py --scan                            # + recount identical function bodies (about 2 minutes)
python3 $p/verify.py --generate --probe --re010 work/re005-unit-order/re010-sep4 --scan   # rewrite records.json
```

- `--re010` runs, through the fixed path `/tmp/node115-re010-action-serializers` that RE-010's `rebuild.py` also
  uses (crate hashes depend on it):

  ```sh
  RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 CARGO_TARGET_DIR=DIR \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path /tmp/node115-re010-action-serializers/research/work-items/RE-010-alt-action-serializers/harness/Cargo.toml \
    --features separate-unit --bin wide
  ```

  It then reads the `wide` objects and their `thin-lto-*.bc` stages with libLLVM 22.1.2 (the system
  `llvm-dis` rejects this bitcode).
- The probe writes `work/re005-unit-order/ordprobe.o`.

## Evidence

### Premise 1 covers every item of a unit (`ordprobe.rs`, records `ordprobe`)

`ordprobe.rs` defines `zz_first_in_source`, `mm_second_in_source` and `aa_third_in_source` in that order and
uses `Vec` growth and an iterator fold. rustc 1.95.0 at `-Copt-level=3 -Ccodegen-units=1` emits its 13
`.text.*` sections in symbol-name order:

- the std and core items first;
- then the cold `.text.unlikely.` alloc items (`grow_one`, `finish_grow`, `do_reserve_and_handle`),
  interleaved by name;
- then the crate's own functions `aa…`, `zz…`, `mm…`, `Zed::bump` and `main`.

So local functions are sorted by name, not by source position. The dispatch packet's 0 descents in 275 adjacent
pairs covered the comparison crate's objects; this probe adds local items and cold sections.

### Node #115: three units (static, records `static`)

The three functions this question is about, and the direct calls `verify.py` checks with capstone:

| Function | VA | FDE | Direct calls |
|---|---|---|---|
| serialize_entry::<str, str> | 0x41b1ac0 | 219 B | write_str 0x41c6110 at +0x30 and +0x6f; write_str 0x41c6610 at +0x46 and +0x96 |
| write_str::<Vec<u8>> | 0x41c6610 | 532 B | to_u8 0x3d52310 at +0x35; do_reserve_and_handle 0x43bd910 at six sites, +0x144 to +0x202 |
| write_str::<&mut W> | 0x41c6110 | 1,270 B | finish_grow 0x43bd550 at six sites; to_u8 at +0x120; do_reserve_and_handle at six sites |

- 0x41c6610 copies its writer argument to r14 at +0x11 (`mov r14, rdi`). Nothing else writes r14 except the
  epilogue `pop`. Each of the six calls to 0x43bd910 is preceded by `mov rdi, r14`, so the writer pointer itself
  reaches do_reserve_and_handle. `write_str`'s writer can only be `captures(none)` where
  do_reserve_and_handle's body is visible.
- 0x41c5410 and 0x41c69b0 (121 B each) pass the dispatch packet's `is_visit_u8` test: serde's default
  `Visitor::visit_u8`, which widens the byte, builds `Unexpected::Unsigned`, formats the invalid-type template
  and calls rmp_serde's `Error::custom`. A default method's legacy symbol is the trait path,
  `_ZN10serde_core2de7Visitor8visit_u8…`, whatever the visitor type is.

Under premises 1 and 2, a function at a higher address whose name sorts lower starts a later unit:

- `…2de7Visitor8visit_u8` sorts before `…3ser12SerializeMap15serialize_entry`. 0x41c5410 lies between 0x41b1ac0
  and both write_str bodies, so serialize_entry's unit ends before them.
- `_ZN10serde_core2de…` sorts before `_ZN3rmp6encode3str9write_str`. 0x41c69b0 lies between 0x41c6610 and
  finish_grow/do_reserve_and_handle (2,061,056 B after 0x41c6610), so those are in a still later unit.
- to_u8 0x3d52310 lies 4,670,208 B before 0x41c6610, before serialize_entry's unit ends; it is in neither
  write_str unit.

The hash suffixes of registry labels come from probe crates, so none of this uses them. Every key above is the
path up to `17h`.

### Region listing (records `region`)

153 registry windows in 0x41b0960–0x41c69b0 have the FDE's extent and an upstream legacy path (no closures,
drop glue or vtable shims; body ≥ 48 B). Their keys, in address order:

| Key (path before `17h`) | Rows |
|---|---|
| `serde_core::ser::Serializer::collect_str` | 2 |
| `serde_core::ser::SerializeMap::serialize_entry` (includes 0x41b1ac0) | 70 |
| `<impl serde_core::ser::Serialize for (T0,T1)>::serialize` | 74 |
| `serde_core::de::Visitor::visit_u8` at 0x41c5410 (descent) | 1 |
| `rmp::encode::bin::write_bin_len` | 2 |
| `rmp::encode::str::write_str` | 2 |
| `std::io::Write::write_fmt` | 1 |
| `serde_core::de::Visitor::visit_u8` at 0x41c69b0 (descent) | 1 |

The keys never descend except at the two default `visit_u8` bodies. Within a key the order is set by the
unknown node hash and is not tested. Labels can be wrong for generic bodies. The unit argument above therefore
relies only on bodies whose identity is fixed by code: the dispatch packet's matches and `is_visit_u8`.

### Linker folding (records `identical_bodies`, `static.duplicate_pair`)

- Node #115 keeps separate copies of identical code. Among 71,916 `.text` FDEs of at most 600 B without an
  LSDA, 3,979 groups (16,987 functions) are equal once every rip-relative and branch field is replaced by its
  absolute target.
- Example: 0x22f6600 and 0x22f6af0, 600 B each.
- An `--icf=all` link would have merged them, so no linker fold redirected 0x41b1ac0's calls to another unit's
  write_str copy.

### RE-010's 219 B builds use route (a) (records `re010_separate_unit_4`)

The RE-010 harness is the only other rustc source known to give 0x41b1ac0's exact 219 B body. A transient scan
of all 13 of its settings found the body in the following builds. `verify.py` does not re-run that scan; it
rebuilds only the first case.

- `separate-unit` at 4 units (`wide` and `alt_action_harness`);
- `separate-unit` at 3 units (`wide` and `alt_action_harness`);
- `inline-maps` at 2 units (`owned`).

The other ten settings give only the 222 B body.

`--re010` rebuilds `wide` at 4 units and reads its save-temps bitcode:

- The two 219 B serialize_entry bodies sit in cgu.1. write_str::<Vec<u8>> (writer `dereferenceable(24)`) is
  defined in cgu.3.
- In cgu.3, before linking, write_str::<Vec<u8>> already has `captures(none)` on its writer. Its remaining
  callees, do_reserve_and_handle and `Marker::to_u8`, are defined in cgu.3; write_marker and
  extend_from_slice are inlined.
- In cgu.1 the write_str declaration has no `captures` attribute at `input`, `after-rename`, `after-resolve`
  and `after-internalize`. It has `captures(none)` from `after-import` on: the ThinLTO import step copies the
  defining unit's pre-link attributes. serialize_entry's compound argument is `captures(none)` after the
  post-link pipeline.

That is route (a): the attribute is inferred in write_str's own unit before linking, which needs
do_reserve_and_handle there. In node #115, do_reserve_and_handle and to_u8 lie in other units than write_str,
so this build does not reproduce the node's layout. It is not a third route. The `alt_action_harness`, 3-unit
and `owned` cases were not examined.

## Implementation and comparison

There is no new Rust implementation. `verify.py` and `ordprobe.rs` are new MIT code.

- Node comparisons are static reads with capstone.
- The duplicate test clears each rip-relative and direct-branch field and compares the absolute targets.
- The RE-010 body match is the SHA-256 of the object's function bytes, equal to the capture-replay R1 body.
- Corruption control: `verify.py` re-derives every recorded field and fails on any difference, and the
  region check fails if a row's FDE extent or the descent list changes.

## Results and limitations

- Premise 1 holds in rustc 1.95.0 for local and upstream items and for cold sections.
- Under premises 1 and 2, node #115 holds serialize_entry::<str, str>, the two write_str bodies, and finish_grow
  with do_reserve_and_handle in three different units, in that address order. to_u8 is in none of the write_str
  units.
- Route (b), a write_str definition in serialize_entry's unit, conflicts with the first boundary.
- Route (a), the attribute inferred in write_str's unit before linking, conflicts with the second boundary:
  the writer reaches do_reserve_and_handle, whose body lies in another unit. This is more direct than the
  to_u8 reading of the capture-replay packet.
- No third route was found:
  - RE-010's 219 B build is route (a) with to_u8 and do_reserve_and_handle in write_str's unit.
  - No linker fold redirects calls.
- Premise 2 is still an assumption. A single `.text` and the unfolded duplicates fit it. A symbol-ordering file
  or another link-time reordering would break it, and nothing static here rules that out.
- Not resolved: what gave node #115's serialize_entry unit its 219 B form.
- No byte window or progress gate is requested.
- Next question: does premise 2 hold at the two boundaries? LLD lays out `.rodata.*` input sections in the
  same object order as `.text`. Private constants referenced by functions on both sides of 0x41c5410 and
  0x41c69b0 would show whether those functions came from one object. If they did, LLD reordered sections. If
  not, the node's build used rustc settings that this toolchain's defaults and the 29-build sweep do not cover.
