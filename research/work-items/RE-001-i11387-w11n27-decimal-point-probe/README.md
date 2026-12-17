# RE-001 #11387 / #3929: decimal point helper and version-discrimination control

Component: assets/decimal dependency provenance. Worker 27, new packet only.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: coordinator snapshot `d448906aa` on `codex/next-eleven-27`; no fetch,
networking or captured program execution. Addresses are ELF virtual addresses.

## Result and assignment limit

The complete previously unregistered FDE `0x5c423d0..0x5c42401` is compatible
with locally licensed rust_decimal 1.36.0 `str::handle_point`. Its 49-byte body
matches all 37 bytes outside three compiler relocation fields. Two clean
16-codegen-unit builds agree. A one-codegen-unit build of the **same source**
produces no matching handle_point body. Thus this body-size/code mismatch
cannot safely serve as a crate-version discriminator without controlling build
settings. This is a new bounded negative result for version identification,
not a successful exact-version pin. The requested version disambiguation is
**unfinished**.

Only rust_decimal 1.36.0 source exists in the assigned repository. The earlier
[display comparison](../RE-002-node115-rust-decimal-display-source/README.md)
retains results and a lock for 1.39.0, but not that release's source. No external
cache, package download or other directory was consulted. A lockfile alone
cannot supply a second licensed source build. The display packet already found
1.36.0 and 1.39.0 indistinguishable at a different function; this packet does
not repeat that measurement or infer that the new helper distinguishes them.

## Observations

The raw FDE at `0xfddb78` points to CIE `0xca6ed8`, start `0x5c423d0`, length
49. The replay decodes those fields from the authenticated ELF, checks full
instruction consumption, and retains every instruction and byte in
`measurements.json`. The current catalogue seed file has no inferred seeds.
A full registry/shard overlap check found no entry covering the selected body;
README/code searches found no prior packet using this start address. Existing
packets mention other decimal parser roots and callees; this is not a claim
that the entire parser was unknown.

The function tests RDX before loading a byte through RSI. Empty input jumps
to `0x5c422c0`. Otherwise subtraction of ASCII '0', an unsigned byte comparison
against 10, and `jae` partition the next byte into digit/non-digit routes.
The digit path decrements RDX, increments RSI, zero-extends R8B and the digit,
and jumps to `0x5c42540`. The other path zero-extends the original byte into
ESI and jumps to `0x5c439f0`. No source-location descriptor is referenced by
this helper, so it supplies no line-number version fingerprint.

The compiler supplies three actual `R_X86_64_PLT32` relocations, each four bytes
with addend -4, at body offsets 5, 36, 45. Only those 12 bytes are omitted from
the instruction comparison; no byte is patched or transplanted. Their target
branch destinations are decoded and checked independently. The corresponding
source destinations are tail_no_has, handle_digit_64 and
non_digit_dispatch_u64. Four generic handle_point instances have identical
unlinked parent bytes. Comparing complete immediate child bodies outside their
own compiler relocation fields reduces this to **two**, not one, compatible
instances. The other digit children have different extents (364 and 411 versus
243 bytes). Symbol suffixes and every outcome are retained. Exact generic
parameters, child relocation closure and production symbol names remain open.

## Reproduce

From the repository root, with Python/pyelftools/Capstone, GNU ar and provisioned
Rust 1.95.0:

```sh
python3 research/work-items/RE-001-i11387-w11n27-decimal-point-probe/replay.py
(cd research/work-items/RE-001-i11387-w11n27-decimal-point-probe && sha256sum -c MANIFEST.sha256)
```

No arguments are required. `--record` is an explicit evidence refresh option.
The replay runs `build.sh` with CGU=1,16,16. It builds repository-vendored sources
directly with rustc, avoiding Cargo resolution or outside source caches. The
vendored rust_decimal build script generates its documentation include in the
packet's temporary directory. num-traits uses std and has_total_cmp (available
in the pinned compiler); arrayvec has no feature cfg; rust_decimal uses std,
opt-level 3, overflow checks enabled. Exact commands are in build.sh; tool
versions, source/license hashes and all candidate measurements are in JSON.
Temporary products are confined to this packet and removed after successful
runs. Compiler sysroot use is intrinsic to the provisioned toolchain.

The authored MIT `probe.rs` executes only the freshly built public source:
14 boundary strings, all 128 ASCII bytes following a decimal point, and
coefficient/scale checks. These establish public-source behavior, not observed
execution of #115. Positive whole-body comparison and separately decoded
branches tie the selected target control flow to that source. Corruption
controls reject each of 37 unmasked-byte bit flips, three displacement bit
flips, a truncated body and a one-byte shifted window. A mutation within a
masked field is tested by the destination checker, not credited as a failure
of the masked comparator. The one-CGU profile is a real same-version negative
control, not a synthetic alternate release.

## Provenance, checks and limits

Sources remain unchanged under their original terms: rust_decimal 1.36.0 MIT;
arrayvec 0.7.9 and num-traits 0.2.19 MIT/Apache-2.0. No upstream source is copied
into this packet. New scripts, probe and documentation are MIT under the root
license. `measurements.json` records hashes of all relevant source/license
inputs. The crate version and vendor tree are repository inputs, not new
independent archive authentication or proof of the target's original lock.

`offline.log` records the successful no-argument replay. `checks.log` records
`make doctor verify reproduce catalogue-check`. Doctor, verify and reproduce passed. Catalogue-check failed on the existing
`research/work-items/RE-007-i3916-risk-tier-by-leverage/records.json` digest
mismatch; its bytes equal HEAD, and checks.log retains actual/expected hashes.
That unrelated evidence was not changed. Doctor reports analysis ready,
exact rebuild not ready, and no Ghidra. No native Ghidra analysis is claimed.
No shared file, byte registry, acceptance gate or numerical credit is changed.
The full repository test suite was not run; the focused compiled-source probe
and static comparator are the tests for this evidence-only change.

Initial exploratory compilation failed because direct rustc did not set
OUT_DIR; using the unchanged upstream documentation build script resolved it.
An exploratory assertion that child comparison would leave one candidate
failed: two remain. That failure is preserved here rather than presenting a
unique instantiation. Neither issue was a target behavior failure.

Remaining gaps: another offline licensed version is needed for genuine
version discrimination; the complete Cargo graph, production feature/profile
settings, transitive helper/data/relocation identity, runtime parser behavior,
whole-library and whole-ELF equivalence are unestablished. Next bounded work is
to compare this helper plus its digit child under identical profiles when a
second authorized repository-local source version is available.
