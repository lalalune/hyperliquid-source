# RE-002 · #11387 · Public dependency constraints and Linux build units

- Component is foundation, delivery area 3 of #3929.
- Target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source snapshot is `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. The integrated manifest and lock hashes are pinned in [replay.py](replay.py).
- Question under investigation is which of the 30 ambiguous public crate rows can be narrowed by the operations at their Locations, release chronology and selected Cargo requirements. How do those rows map to the frozen integrated Linux build?
- Static observations and conditional inferences only. This packet changes no source dependency, lock, catalogued window or gate. The public hyper row excludes the separate private fork. New material is MIT. No crate sources are redistributed.

## Results

[comparison.json](comparison.json) keeps all 131 directory rows of the
[version table](../RE-002-i11387-crate-version-table/README.md) separate.
Its `versions` and `verdict` refer to the original table, `conditional` and
`excluded` give this test's candidate sets and reasons. The ELF reader
recomputes all 2,741 distinct (file, line, column) positions, checks each
directory's digest and verifies a descriptor VA and path per row. It follows
the eight-byte R_X86_64_RELATIVE path pointer in each 24-byte Location and
checks its zero placeholder, path length and two u32 coordinates.

| Measure | Observed |
|---|---:|
| Original table rows with one / several candidates | 101 / 30 |
| Range candidates with checksummed archive line replay / imported checksummed publication scores | 63 / 22 |
| Range rows narrowed / reduced to one in the conditional test | 14 / 10 |
| Total row-version pairs before / after | 186 / 154 |
| Original table matches / conflicts / missing by package name in the lock | 24 / 8 / 99 |
| Lock rows retaining a conditional candidate / also a Linux library unit | 22 / 21 |

A singleton is relative to this finite table and these assumptions. For example,
the [serde_json comparison](../RE-002-node115-serde-json-release-sites/README.md)
also studied releases outside the two candidates here. Nothing establishes
all historical releases or licenses from a directory name.

The [version table](../RE-002-i11387-crate-version-table/README.md) was later
rescored against all 7,269 published releases. This packet uses the earlier
finite table and lock, both pinned by digest in replay.py, so replay it at
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. Use the newer table for candidate
sets. In it Mio 1.2.0 to 1.2.3, arrayvec 0.7.6 and 0.7.7, several
alloy-rpc-types-eth 2.x releases and socket2 0.6.3, 0.6.4 and 0.6.6 also fit,
so the singletons here do not hold against every release. It also excludes
alloy-evm 0.39.0, which is retained here. The four operation checks below and
the release chronology are independent of the table.

## Evidence from linked panic paths

Three of the 25 range rows with every archive rechecked have different
complete source lines at observed coordinates. The other 22 rows have
identical full lines across their tested releases. [sites.py](sites.py)
checks all four differing coordinates using ELF virtual addresses. It
re-reads each FDE's PC-relative start and length, linearly decodes the entire
caller and helper, checks the conditional branch and operand bytes, follows
the Location and indirect call through its dynamic relocation, and checks
the message. [offline.log](offline.log) records bytes, FDE hashes, slots
and message addresses. These are targeted xrefs, without a completeness
claim about all callers.

| Source row and coordinate | Original instruction and data evidence | Interpretation among the tested versions |
|---|---|---|
| alloy-rpc-types-eth filter.rs 1072:21 | `0x26e90ac` compares R12 with 4 and jumps on equality to `0x26e9807`. EDI and ESI are both 4. RDX names `0x6437298`. Helper `0x1680cbf` references the bounds message at `0x4400ef`. | 2.1.1 indexes topics. 1.7.3 constructs a block option and 2.5.0 converts an address. |
| alloy-rpc-types-eth transaction/mod.rs 194:17 | `0x16ef579` adds two limbs with carry and branches on carry to `0x16ef5fc`. Location `0x640b6e0`, helper `0x1681da0` and add-overflow text `0x46eadd`. | 2.1.1 and 2.5.0 add a base fee as u128. 1.7.3 has a comment. Both coordinates together support 2.1.1. |
| arrayvec array_string.rs 234:33 | `0x5c433fb` compares R11D with 32 and jumps above to `0x5c435e4`. Location `0x64c13c8`, helper `0x1681e40` and subtract-overflow text `0x46eb80`. | 0.7.4 adds to length. 0.7.8 and 0.7.9 subtract length from capacity. |
| unlabelled socket2 sockref.rs 88:9 | `0x5ce009c` tests ESI and branches on sign to `0x5ce0111`. The 25-byte assertion at `0x94dc77` reads `assertion failed: fd >= 0`. Location `0x64c6fc0`. | 0.4.10 has a comment. 0.5.7 and 0.5.10 read the fd. 0.6.5 and 0.6.7 assert nonnegativity. The separate labelled directories stay unchanged. |

The operation classifications in the index projection come from matching
expressions on those four lines. They assume the unmodified source layouts
and ordinary rustc caller attribution. A private edit, macro expansion or
different source attribution could change the conclusion.

## Release and graph assumptions

The verified detached signature has a creation-time subpacket at decoded
bytes 31–36, including length and tag. It encodes 2026-10-25 09:01:46 UTC.
The time is signer-supplied. Assuming an accurate signing clock and public
crates.io releases already published at signing, the Cargo sparse records
put arrayvec 0.7.9, jsonrpsee-core 0.26.2, Mio 1.2.5 and 1.2.6 and socket2
0.6.7 outside the interval. Pre-publication checkouts and backdated signatures
would invalidate this filter. The [projection](index-projection.json)
retains 184 package-version records across 124 names, with publication times,
archive and raw sparse-record SHA-256 values, selected requirements, and
line hashes and license declarations where an archive was rechecked.
No online registry or captured executable was accessed.

For `EDGES` in replay.py, require mutual support between remaining releases
at each selected public edge until no further change. Only exact and caret
three-part requirements occur there. Assume one corresponding observed
version per selected edge, unmodified manifests and the Tokio net feature.
The unlabelled socket2 row is the one tested for this Tokio edge.
For bzip2-sys, assume the integrated RocksDB configuration with librocksdb-sys
0.11.0+8.1.1 enabling bzip2 and forwarding static. The latter is a local
configuration test. The [linked RocksDB and bzip2 evidence](../RE-002-node115-dep-vendored-crates-bzip2-sys-proof/README.md)
by itself does not prove a Cargo feature name.

- The resulting singletons within the 30 ranges are alloy-rpc-types-eth
  2.1.1, ark-bn254 0.5.0, arrayvec 0.7.8, Mio 1.2.4, socket2 0.6.5 and
  revm-bytecode, revm-context, revm-handler, revm-inspector and revm-state
  41.0.0. The latter five agree with [the revm release comparison](../RE-011-i3918-revm-version/README.md).
- Four other sets shrink. alloy-primitives retains 1.6.1 and 1.7.3.
  bzip2-sys retains 0.1.11+1.0.8 and 0.1.12+1.0.8. Both jsonrpsee rows
  retain 0.26.0 and 0.26.1. In particular the table has no 0.25.x
  jsonrpsee-types candidates. A matching untested 0.25.x could change that
  result. The table does not contain the complete universe of public releases.
- The other 16 ranges survive unchanged. The log lists each test. For five
  rows with incomplete local archives, some or all line tests rely on the
  earlier checksummed [publication scores](../RE-002-i11387-crate-version-table/published.json).
  Identical occupied lines or equally scoring tokens leave changes elsewhere
  unresolved.

## Cargo units and comparison

The 416-package lock SHA-256 is
`ec03b69f3a9fa861f2c3bc5167998262f25faf9cd33d68df111de1baa4484b48`.
Cargo 1.95.0 plans the frozen release binary using the unstable unit graph.
Only `lib` build units for the table names and librocksdb-sys are recorded.
The 30 package-version keys include each manifest path and digest, declared
license, top-level license file hashes and effective features split by Linux
and host. They show both bytes versions, both host-only shlex versions and
host plus target memchr. The original 24 lock matches lose arrayvec 0.7.9
and Mio 1.2.5 to publication chronology. Of the 22 left, shlex 1.3.0 is
host-only. A planned library can be discarded by the linker. The effective
features are local observations. Target features remain unresolved.

[mio.log](mio.log) compares the frozen Linux Mio package and direct builds
of all four checked archives. This extends the [earlier Mio packet](../RE-002-node115-i11387-a/README.md)
with a controlled release swap. The direct builds use the same locked libc
rlib, 2021 edition, Linux x86-64, net/os-ext/os-poll, opt-level 3, 16 CGUs,
overflow checks enabled, unwind and embedded bitcode disabled. The script
reports the object hash and differing fixed bytes for every compared symbol.
The four target extents total 1,011 bytes. All 28 four-byte PC-relative fields
have addend -4, zero placeholders and operand-boundary checks. The log gives
offset/type@destination in hex except decimal relocation types 2, 4 and 9.
Their checks include symbol resolution for imports, the PLT unwind slot,
expected helper destinations and the Unix pair data references. No other
bytes are masked.

| Target | Size | Fixed | Mio 1.0.2 | 1.2.4, 1.2.5, 1.2.6 and lock |
|---|---:|---:|---|---|
| TCP accept `0x475b050` | 260 | 248 | equal outside fields | equal outside fields |
| Unix stream pair `0x475b160` | 175 | 135 | equal outside fields | equal outside fields |
| TCP connect `0x475b2e0` | 271 | 239 | equal outside fields | equal outside fields |
| TCP bind `0x475b3f0` | 305 | 277 | differs at +0xe8, +0xe9 | equal outside fields |

At `0x475b4d7`, ESI is 128 immediately before listen through `0x64eb070`.
Mio 1.0.2 passes 1,024. That release matches 897 of the 899 fixed bytes.
The three 1.2 releases match 899/899. The target pair data selects
stream.rs 707:61, rejecting datagram.rs 976:63 despite equal instructions.
The check strips only the prefix through `/library/` for these std paths.
The connect drop helper extent mismatch in the prior packet remains open.
A separate exploratory direct rustc invocation with explicit `-Clto=false`
gave 194-byte bind and 158-byte connect for 1.2.4 and 1.2.6. The replay
uses rustc's default for this option as in the matching Cargo build.
No raw full-body equality, linked helper closure or new byte credit follows.

## Reproduce

Run at the checkout root after authenticating the capture with `make verify`
and with the target FDE index present. Recorded on macOS arm64 with Python
3.12.14, Capstone 5.0.7, pyelftools 0.33, GNU ar 2.47.20260726 and the
Rust 1.95.0 toolchain with the x86_64-unknown-linux-gnu target. The default
replay needs only the retained index projection, repository and offline
Cargo inputs. The optional archive replay uses a local crates.io Cargo
cache containing the listed archives and sparse records. The Mio comparison
needs its four archives. Use a fresh scratch target directory.

```sh
set -eu
p=research/work-items/RE-002-i11387-pair23-A-release-constraints
export CARGO_BUILD_JOBS=1
export CARGO_TARGET_DIR="$(mktemp -d "$PWD/work/i11387-A.XXXXXX")"
python3 -B "$p/replay.py" > "$CARGO_TARGET_DIR/offline.log"
diff -u "$p/offline.log" "$CARGO_TARGET_DIR/offline.log"
python3 -B "$p/replay.py" --registry "${CARGO_HOME:-$HOME/.cargo}/registry" > "$CARGO_TARGET_DIR/archives.log"
diff -u "$p/offline.log" "$CARGO_TARGET_DIR/archives.log"
python3 -B "$p/mio.py" > "$CARGO_TARGET_DIR/mio.log"
diff -u "$p/mio.log" "$CARGO_TARGET_DIR/mio.log"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The registry check rederives the projection including index-line hashes.
A later index edit can cause a difference. Cargo warns about an unused
zerocopy patch. The unit graph uses RUSTC_BOOTSTRAP only for Cargo's
planning invocation. The separate Mio compile uses stable rustc directly.
Controls reject an incompatible operation that empties the arrayvec set
and flips in the bind opcode and listen displacement in all five builds.
Caret, exact and publication timestamp boundaries are also checked.

## Remaining work

Issue #11387 stays open. This packet does not integrate new upstream sources,
authorize feature changes, link the full node or verify its TLS behavior,
shared-library order, version requirements or complete imports. No progress
gate is requested. A next discriminating test is to score jsonrpsee-types
0.25.0 and 0.25.1 against the same Locations before treating their parent
versions as excluded outside this table.
