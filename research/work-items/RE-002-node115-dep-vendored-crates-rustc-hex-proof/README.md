# RE-002 #3929 · rustc-hex error conversion in node #115

Linux x86-64 foundation / vendored-crates, ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. This packet adds a
downstream Rust instantiation, offline build and verifier, raw log and
manifest only. All addresses below are ELF VAs unless marked file offsets.
No execution of the capture or generated objects.

## Coordinator candidates

All three registered windows have complete linked matches. These replace
prior comparisons in place, adding zero denominator bytes. No gate changes.

| FDE [start,end) | Prior packet | Raw | GNU ld | Interpretation |
|---|---|---:|---:|---|
| 0x14cad10..0x14cad38 | RE-001-i3906-error-bytes-dispatch | 32/40 | 40/40 | FromHexError description |
| 0x14cb5c0..0x14cb5cc | RE-001-node115-exact-copy-registration | 8/12 | 12/12 | anyhow object_ref for FromHexError |
| 0x14ccab0..0x14ccadb | RE-001-node115-foundation-fde-twins | 35/43 | 43/43 | anyhow Error::new for FromHexError, previously compared via Utf8Error |

The current catalogue and docs/PROGRESS.md were checked at base. The seed
file has no inferred addresses. check.py reads the FDE records themselves
using the indexed CIE-relative and PC-relative fields, decodes each full
candidate through RET and checks for branch-free bodies. offline.log gives
compiler bytes, actual RELA entries, differing offsets and linked bytes.
All 20 differing bytes fall in five relocations. No masks or code edits.

## Evidence and inference

* RE-002-node115-vendor-inventory and RE-002-build-provenance agree on
  unversioned rustc-hex. The one z_vendor/rustc-hex/src/lib.rs starts at
  file offset 0x43a113. The primitive-types-link full lock pins the public
  2.1.0 comparison input. We recheck that packet's linked Debug, Display
  and next against all 1,201 target bytes. There is no basis here to
  exclude a local fork or to assign an exact node Cargo graph.
* The parser at 0x150d640 loads next via 0x64e0b90 and calls through rbp.
  Tag 3 branches to 0x150d83c. Tag 2 continues the 20-byte loop.
  Otherwise the edge at 0x150d7e3 reaches 0x150d8e7, stages the 16-byte
  payload and calls 0x14ccab0 at 0x150d920. A separate final next call
  checks exhaustion. This extends RE-001-node115-cid-address-reader
  through the type-erasure boundary.
* The unique adjacent Debug and Display RELATIVE addends select the
  16-byte, align-8 Error table at 0x63f96f0 independently of object_ref.
  The compiler table points to the same named formatter pair and a
  Display supertrait table. Slot +64 selects description. Its two
  compiler literals each occur three times but their section-order pair
  occurs once at 0x464b54. Discriminant zero returns "invalid character"
  (17 bytes), one returns "invalid length" (14).
* Constructor candidate 0x14cc440 independently loads 0x63fa408 at +5.
  The compiler constructor refers to the table containing object_ref
  at +8 and object_downcast at +24. The latter target 0x14cbba0 compares
  the same 16 bytes at 0x453340 that Error::type_id at 0x14c5a90 loads.
  The preceding table fails this test. This identifies the formerly
  unresolved native TypeId by association. The compiled pair also agrees
  internally but has a different TypeId. No TypeId substitution.
  The borrow returns payload at +56 and the independently selected table.
* For Error::new the linker places the local constructor section at that
  candidate entry. The other call uses the unique GOT slot for the
  Backtrace::capture body checked against RE-002-node115-thinlto-constant-references.
  A trial shared link measures the named import's GOT offset before
  positioning the section. GNU ld resolves all candidate fields without
  reading their target displacements as inputs.

## Replay from repository root

Use Python 3.12 with pyelftools and Capstone, GNU binutils and rustc
+1.95.0 on Linux AMD64. replay.sh checks the two cached crates.io archives
against the SHA-256 pins in the script, extracts under ignored work/,
and compiles serially with std, opt-level 3, overflow checks and one CGU.
The archives retain upstream terms. No dependency source is included.
The std_backtrace cfg follows anyhow 1.0.86 build.rs for this toolchain.

```sh
set -eu
p=research/work-items/RE-002-node115-dep-vendored-crates-rustc-hex-proof
make doctor >work/rhex/doctor 2>&1
make verify >work/rhex/verify 2>&1
bash "$p/replay.sh" >work/rhex/recheck
cmp "$p/offline.log" work/rhex/recheck
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Create work/rhex first with `mkdir -p work/rhex`. Separate builds reproduce
the comparison log. Flipping the first byte of the actual rodata pair in
memory must fail the same locator. Omitting std_backtrace yields +8
instead of +56 outside the relocation. Both controls are logged.

The constructor differs in size (178 compiled versus 169 native). Its
entry is a placement constraint only. The scratch shared link leaves
external imports unresolved. Table slot +48 and +72 share a local helper
but have distinct target addresses. Whole tables, other helpers, unwind
bytes, private caller source, build identity and runtime remain open.
