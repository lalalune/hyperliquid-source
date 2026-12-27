# RE-010 #3912 · HIP-3 MessagePack buffered sub-deployer writer (`0x45a09f0`)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reconstruction at `3a2ab957b1`. No node or probe execution.

[RE-010-i3912-hip3-sub-deployer-content-115](../RE-010-i3912-hip3-sub-deployer-content-115/README.md)
matched the JSON-path buffered `SetSubDeployerInput` writer at `0x459ec70..0x459f3a1`
(1,841 B) and left the MessagePack sibling at `0x45a09f0..0x45a11c3` (2,003 B)
as a 1,955-byte `extent-mismatch` candidate (`rmp.bin`), noting that the node
retains the first field's `RawVec::grow_one` capacity check around `+495` whereas
the 1,955-byte build folded it away. This packet closes that 48-byte divergence
cleanly with stable `rustc 1.95.0` and zero `-Z` flags.

## Result

| Target FDE, exclusive end | Incoming call | Prior candidate | Rebuilt object | Raw equal | Outside relocation fields | Unwind (CIE / FDE / LSDA) |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `0x45a09f0..0x45a11c3` | `0x467bc2e` (in `0x467bc00`) | 1,955 B (`extent-mismatch`) | 2,003 B | 1,815 / 2,003 | 1,807 / 1,807 (49 fields) | `equal` (32 / 84 / 157 B) |

The updated [registry shard](../../byte-windows/re-010-i3912-hip3-sub-deployer-content-115.json)
replaces `node115-i3912-hip3-sub-deployer-content-45a09f0` with `body.bin` and
`record.json` while keeping the superseded 1,955-byte `extent-mismatch` row
verbatim in `prior_candidate`, preserving `component: "action-wire"` and
`dependency: "vendored-crates"` with no identity gate change. The prior packet
directory `RE-010-i3912-hip3-sub-deployer-content-115/` is left untouched.

## Why the 48-byte divergence occurred

In the MessagePack instantiation, `Result<Content, rmp_serde::encode::Error>`
carries a niche (`0x8000000000000004`) that introduces an extra control-flow
edge after field 1 (`variant`) compared to `serde_json::Error`. During LLVM's
pre-link GVN pass, MemoryDependence/CaptureTracking walks forward from the
initial 3-element `Vec::with_capacity(3)` allocation with a 32-basic-block
reachability cutoff:

- When `Vec<(&'static str, Content)>::drop` (`alloc::vec`) compiles in a
  separate pre-link CGU (as under default `-Ccodegen-units=16` in the tiny
  prior probe), the pre-link function stays under 32 reachable blocks, GVN
  proves the newly allocated buffer cannot escape before field 1's `push`, and
  it folds away field 1's capacity check and `RawVec::grow_one` call, emitting
  1,955 bytes (46 relocations).
- When `Vec::drop` lands in the same pre-link CGU as
  `ContentSerializer::serialize_newtype_struct` (`serde`), while
  `RawVecInner::try_allocate_in` (`alloc::raw_vec`) and
  `vote_global::User::serialize` stay in separate pre-link CGUs (as happens
  naturally in a large ThinLTO binary), inlining `Vec::drop` prior to GVN
  pushes the CFG over the 32-block cutoff so GVN preserves field 1's
  `RawVec::grow_one` at `+502` (`+0x1f6` -> GOT `0x64e5f98` -> `0x43bc0c0`) and
  its cleanup path, matching all 2,003 bytes outside the 49 four-byte
  relocation fields and matching the 157-byte LSDA exactly.

## Honest build hypotheses and boundaries

- [driver.rs](driver.rs) (`#![forbid(unsafe_code)]`) reuses the exact
  `Hip3SubDeployerActionVariant`, `UnvalidatedCollection`, and `User` types and
  the `#[repr(C)]` / `#[inline(always)]` `SetSubDeployerInput` model from
  [RE-010-i3912-hip3-sub-deployer-content-115](../RE-010-i3912-hip3-sub-deployer-content-115/driver.rs).
- The `Action` / `PerpDeploy` / `AltCollection` wrapper, the four
  `User` serializer references, the `VecDeque<Pad<1..=120>>` references, and
  `-Ccodegen-units=4` are **probe CGU-partitioning devices** used to place
  `serde` + `alloc::vec` in one pre-link CGU without `alloc::raw_vec` or
  `vote_global::User::serialize`. They are not claims about the node's enclosing
  action schema or dead `VecDeque` types in node #115.
- [record.json](record.json) records all 49 four-byte relocation fields (`6`
  `R_X86_64_PC32` literals, `16` `R_X86_64_PLT32` direct calls, `27`
  `R_X86_64_GOTPCREL` / `GOTPCRELX` indirect operands), all resolved targets
  through `R_X86_64_RELATIVE` GOT entries, nested calls to `0x44a48f0`
  (`Hip3SubDeployerActionVariant::serialize` at `+364`) and `0x459eb40`
  (`ContentSerializer::serialize_newtype_struct` for `Address` at `+612`), all
  four `RawVec::grow_one` sites (`+502`, `+871`, `+1025`, `+1187`), and exact
  CIE / FDE / LSDA records (`equal`). Recording a callee address does not by
  itself prove the callee's body.

## Reproduce

Use stable `rustc 1.95.0` (`x86_64-unknown-linux-gnu`) offline with the
repository-vendored crates and locked `Cargo.lock` from
`RE-010-alt-action-serializers/harness`. The build stops at relocatable `.o`
objects and never links or executes any binary:

```sh
p=research/work-items/RE-010-i3912-hip3-sub-deployer-rmp-45a09f0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
rustfmt +1.95.0 --check "$p/driver.rs"
python3 -B "$p/verify.py" --controls
python3 -B "$p/verify.py" --rebuild --controls
python3 -B -m unittest tests.test_i3912_hip3_sub_deployer_rmp_45a09f0_115 tests.test_i3912_hip3_sub_deployer_content_115
```

[offline.log](offline.log) records two independent fresh offline builds
producing identical `body.bin` (`caaf267aedb6aaf9da0f8f8b9ef5585118c1d4db213a3cfd1615d2f247ee3993`),
exact CIE/FDE/LSDA equality, and rejection of all 1,807 non-relocation byte
flips plus 13 structural, relocation, literal, target, and unwind corruptions.

## Second Linux checkout, PR #50756

On the #115 review build at 83e767c80b6, the original `--rebuild` check
reported `rebuild differs from committed evidence` after two identical
builds. The original [record](record.json) and [log](offline.log) remain
unchanged. The [second log](rebuild-linux.log) includes the complete fresh
object frame. In this checkout the CIE is 0x24 bytes behind the reference
instead of 0x58, the writer hash suffix is 2320c0bdbbf6ac00 instead of
e457338cb56011ad, and the exception table has index 5 instead of 6.
All 2,003 unlinked code bytes, field records, targets, CIE, call frame
instructions and LSDA match the original build.

The two fresh builds still have to agree on every raw frame field. Only
when comparing across checkouts, after resolving the fresh FDE against
the object's actual CIE, writer and LSDA, the verifier ignores FDE bytes
4 through 7, the Rust symbol hash suffix and local exception-table number.
The offsets, relocation kinds, addends and writer identity remain checked.
The saved and new frames each have to reproduce the #115 unwind records.
Three more controls change the referenced function, the LSDA addend and
the CIE displacement. This comparison changes no code or data window.
