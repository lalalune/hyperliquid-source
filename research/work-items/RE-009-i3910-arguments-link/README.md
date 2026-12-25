# RE-009 #3910 · Shared directory registration and the argument initializer

The feature-enabled DB constructor now takes the same process-wide key
as Foundation. Four integration tests fail with the old private map and
pass with the shared registration. In a separate compiler experiment,
the real DB, Foundation and checkpoint-discovery crates reproduce the
2,364-byte initializer together with the five previously matching
argument-cache functions, the constructor and both directory release
paths. This includes **4,648 matching fixed bytes across eleven complete
functions** in one analysis library. Absolute placement uses supplied
#115 addresses.

The only captured image read here is Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only tests of independently written source execute. Neither the captured
node nor any generated analysis library runs. No catalogue, ownership,
registered window totals or completion gates change.

## Why Foundation and DB must share the registration

[registration.py](registration.py) follows the constructor and unwind
paths in the target. It also checks the corresponding data flow in the
new source links. The interpretation builds on the earlier
[Foundation registration](../RE-001-node115-foundation-registration/),
[directory construction](../RE-009-node115-owned-dir-lifetime/),
[hub ownership](../RE-009-node115-db-hub-ownership/) and
[Arc cleanup](../RE-009-i3910-storage-owned-dir-arc-drop/) records.

1. In the function beginning at `0x16961b0`, `0x1696370` calls through
   RELATIVE slot `0x64e11e0` straight to `0x1560e30`. There is no wrapper
   on this edge. The first two string arguments are `OwnedDbDir` of
   length ten and the original path pointer and length. RDI points to
   the output at `rsp+0x118`.
2. Strict registration and both attempts in the fallback routine
   `0x1560ab0` acquire the byte at `0x64ffe60`. They pass the tree at
   `0x64ffe68` to `0x153a130`. The insertion result at `0x1560ecc`
   selects the duplicate branch, unlock at `0x1560f11` and diagnostic
   at `base/src/singleton_set.rs:12:13`. The strict success path stores
   the owned name at +0, borrowed group at +24 and false at +40. The
   removal routine at `0x1570bf0` formats the same joined key using the
   literal double-colon template at `0x440f12`. It takes the same lock
   and passes the same tree to `0x153aa70`. A missing key selects
   `base/src/singleton_set.rs:46:13`.
3. The interpreter tracks moves after the successful claim. It starts
   with distinct byte labels for the 24-byte path and the 48-byte token,
   including opaque padding. The stack value at `rsp+0x28` and the
   successful heap allocation both contain two 64-bit counts set to one,
   the path at +16 and the registration at +40. The allocation is 88 bytes.
   A failed registration lands on the original path cleanup at `0x169670a`.
4. **Two release functions have different responsibilities.** If the
   allocation-error call at `0x16966ed` unwinds, its landing at `0x16966f5`
   drops the temporary stack value through `0x16966fd → 0x1696780`
   (231 bytes). In the ordinary input-tree loop, `0x2433e4f` decrements
   the strong count. Only a zero result reaches `0x2433e5d`, which calls
   through R15, loaded from `0x64e2100`, to `0x1697d00` (286 bytes).
   The latter receives the address of the Arc pointer and also handles
   the weak counter on both return and unwind. The earlier 179-byte
   feature-link `drop_slow` belongs to this second role.
5. Both functions check the same cell at `0x64f01c0` and force the same
   Once before releasing the path and registration. The ordinary
   registration calls use `0x64e10a0 → 0x1570bf0`. If forcing unwinds,
   their distinct cleanup helpers at `0x1696730` and `0x1697a60` use the
   very same slot. The extra last-owner function is outside the earlier
   [25-FDE Storage inventory](../RE-009-i3910-arguments-force/).
   It does not change that inventory's 140 references or 45 slow calls.

[behavior.patch](behavior.patch) contains the independently reviewable
change and four tests. With `shared-arguments`, `OwnedDbDir::new` calls
`node115_base::registration::Registration::strict("OwnedDbDir", &dir)`.
Standalone builds retain their own implementation. Tests check both claim
orders, a distinct path spelling, retry with a suffix, two strong aliases
and a surviving weak handle, joined-key collisions across different group
and name pairs, and cleanup of a successful Exchange claim when Rpc fails.
The source still uses `std::sync::Mutex` with poison recovery. Its lock
operation is four bytes wide. Its strict and drop bodies are 581 and 434
bytes in the recorded layout link versus 442 and 347 in #115. This
experiment verifies their shared object and call roles only.

## One feature-enabled source graph

[driver.rs](driver.rs) retains the exact earlier typed export prefix and
adds a real jemalloc global allocator, a publishing wrapper and a directory
constructor. The build uses the actual locked `node115-db` dependency graph
with `shared-arguments`. It builds only `tikv-jemallocator` from the prior
[allocator lock](../RE-009-i3910-storage-owned-dir-arc-drop/harness/).
The linked source graph contains a single 32-byte Foundation `ARGUMENTS`.
The 79-byte owner force method remains reachable from the owner export
and three live scan calls. [linked.py](linked.py) checks their targets,
the accessor, table and poison slot, and the registration and release
symbols. It counts 19 direct PC32 cell references in the layout graph,
including three each in by-value release, ArcInner cleanup and ordinary
last-owner release. Historical and behavior-only links have ten direct
references and call the owner method out of line for all three releases.

[layout.patch](layout.patch) is a **scratch-only experiment** applied after
the behavior change. It passes the real `std::env::args` factory to the
generic summary routine, uses the explicit end bound `arg.len()` and calls
the cached argument accessor directly from the feature-enabled destructor.
The public iterator API remains available. A Foundation string predicate
is shared by the DB's two shell wrappers. The live `discard_wrapped` export
uses the actual `2>&1` check, providing a second string-search use alongside
`/cham/`. The code passes no placeholder string to the initializer.
The source orders and path remaps deliberately supply the target line
locations. The constructor changes from `31:9` to `34:9` with behavior and
to `21:9` in the layout. Argument locations move from `54:13` and `56:26`
to `28:13` and `30:26`. These are observed target inputs to the experiment.

The [build script](run.sh) uses Rust 1.95.0 and LLVM 22.1.2 on Linux
x86-64, release optimizations with overflow checks, ThinLTO, two codegen
units for Foundation, one for the cdylib, and an import limit of 190.
The final link sets both LLVM function-specialization savings thresholds
to zero and the minimum function size to 250. The available results show
one sufficient compiler and source arrangement. Original crate partition,
source spellings, flags and link order remain unknown.

| Locked variant | Initializer | Constructor | ArcInner | Last strong | Matching fixed bodies tested |
| --- | ---: | ---: | ---: | ---: | ---: |
| Historical sources under this link profile | 2,444 | 1,401 | 160 | 209 | 5 of 9 |
| Shared registration only | 2,444 | 1,401 | 160 | 209 | 6 of 9 |
| Both patches without the three specialization options | 1,468 | 1,401 | 231 | 286 | 10 of 11 |
| Both patches and the selected profile | 2,364 | 1,401 | 231 | 286 | 11 of 11 |

The historical constructor had the correct size and a different body.
The behavior-only constructor matches fixed bytes and unwind, with the
wrong source line in its location descriptor. The additional two cleanup
helpers are tested in the inline variants only. [search.log](search.log)
retains 49 exploratory link reports, including the earlier 2,598-byte
system-allocator baseline, 2,448 with jemalloc, 2,444 with the adjusted
import limit, 2,358 with the explicit suffix bound, 2,396 with the
iterator factory and 2,111 in a one-unit Foundation trial. Detailed probes
of some aggressive specialization variants could not select a unique
Once symbol. They remain failures. The preliminary comparisons cover
different source orders and optimization partitions. Only the four clean
variants above enter the final comparison. Scratch paths in tracebacks
are shortened and trailing whitespace removed from the search log.

## Raw comparison and limits

| Target start | Role | Bytes | Raw equal | Four-byte fields | Fixed equal |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x1560a40` | Argument getter | 107 | 67 | 10 | 67 |
| `0x5c87d50` | Once | 540 | 508 | 10 | 500 |
| `0x155fd80` | Forced callback | 78 | 66 | 3 | 66 |
| `0x1568980` | Callback shim | 78 | 66 | 3 | 66 |
| `0x5c9d1a0` | Poison diagnostic | 29 | 19 | 3 | 17 |
| `0x1568de0` | Argument initializer | 2,364 | 2,172 | 54 | 2,148 |
| `0x16961b0` | Directory constructor | 1,401 | 1,299 | 35 | 1,261 |
| `0x1696780` | Temporary ArcInner cleanup | 231 | 179 | 14 | 175 |
| `0x1697d00` | Ordinary last strong release | 286 | 224 | 16 | 222 |
| `0x1696730` | Registration cleanup in construction | 79 | 63 | 4 | 63 |
| `0x1697a60` | Registration cleanup in last release | 79 | 64 | 4 | 63 |
| **Total** | | **5,272** | **4,727** | **156** | **4,648** |

[records.json](records.json) stores compiler-linked bytes, ELF placements,
unmodified FDEs, CIEs, LSDA data and controls. The fixed comparison masks
only four-byte `R_X86_64_PC32`, `PLT32` and `GOTPCREL` fields emitted in
`.rela.text`. [placement.py](placement.py) requires the precise offsets
and kinds. It uses supplied addresses from the earlier force, initializer,
constructor and ArcInner packets, plus the explicit last-owner and cleanup
maps. It assigns the previously open ArcInner fields +14, +98 and +117
to the state, cell and state. Fresh source links independently check 58
distinct destinations by dynamic slot, symbol role, exact literal,
source location, vtable, jump table or specific function instance.
Encoding only these displacements yields **5,272/5,272 bytes** at those
supplied addresses. This is a placement-conditioned result. It does not
recover the original linker map independently or certify helper bodies,
static objects, all reachable code or a complete executable.

The unwind comparison retains length, extent, instructions and padding.
It excludes only the CIE personality displacement and the FDE references
to CIE, code and LSDA, following each separately. All 31 call-site rows
and the seven complete LSDA records (233 bytes) agree. The 227 negative
controls include every displacement, eleven fixed bytes, changed masks,
field kinds, CFI, LSDA and registration slots, key bytes, state operations
and copy destinations. Each isolated displacement change still survives
the fixed-byte comparison and fails the placement comparison.

## Replay and historical input recovery

Run from the repository root with Python 3, Capstone 5.0.7 and pyelftools
0.33. The first command group needs the pinned artifact and adjacent
evidence packets. The optional build also needs Linux x86-64, rustup
1.95.0, GNU patch, a C toolchain, GNU binutils and the locked crates in
the offline Cargo cache. Use a new working directory.

```sh
q=research/work-items/RE-009-i3910-arguments-link
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/verify.py" --self-test

out=$(mktemp -d work/argument-link.XXXXXXXX)
bash "$q/run.sh" "$out/build"
python3 -B "$q/verify.py" --objects "$out/build" --self-test
```

[INPUTS.sha256](INPUTS.sha256) extends the 529 historical force inputs
with the additional test, build and evidence dependencies, for 552 pins.
The source preimages come from `c26704e81e104b5738a84c957f8f538df3b04088`.
The earlier [force input list](../RE-009-i3910-arguments-force/INPUTS.sha256)
includes the corrected `retry.rs` pin. Its SHA-256 is
`b18bf6fa3a8ba84dac2b2ed7b5c331f6f9a9ba9666c157f505189b57c79b3703`.
Two source inputs advanced when the feature began sharing registration.
[stage.py](stage.py) copies the selected files to an empty directory.
Both manifests also pin the reader before [LZ4 support](../RE-009-i3910-blocks41/).
The [reader patch](lz4-reader.patch) reverses that specific change in
the copy before the historical hash check. The [replay log](../RE-009-i3910-process-lock/lz4-replay.log)
includes the failing preconditions, recovered digests and link controls.
Extending the same reader to other native codecs and dictionary lookup
[blocked the four replays again](codec-before.log). The existing patch
only accepts its LZ4 postimage. [This additional patch](codec-reader.patch)
first recovers that postimage in the private copy. Both intermediate and
original digests are required. The [rerun](codec-after.log) checks the
original input sets and private-copy controls.
Wiring the [whole-table lookup](../RE-009-i3910-sstlookup45/) changed
the module declarations and the legacy codec description. The same
[four comparisons failed](table-before.log). The [narrow reversal](table-reader.patch)
checks the new postimage and the exact previous reader digest before
the two older steps. [Twelve projections and six isolation controls](table-after.log)
check recovery without changing the source checkout.

For an integrated checkout the script also reverses the known postimages of the
[argument owner](argument-owner.patch) and [registry](registration.patch)
changes before reversing [behavior.patch](behavior.patch). It requires
every historical digest before rebuilding the two variants. The behavior
variant is checked against the checkout immediately before the argument
changes. All edits are confined to the new folder. Unknown source states
fail the comparison. The [joint link](../RE-009-i3910-process-lock/)
records the later implementation without historical source patches.

For the original [force replay](../RE-009-i3910-arguments-force/) only,
use the following commands. The `--force` option restores the 529 files
in a new root and symlinks only the pinned artifact. No tracked source or
old packet changes.

```sh
p=research/work-items/RE-009-i3910-arguments-force
q=research/work-items/RE-009-i3910-arguments-link
out=$(mktemp -d work/argument-rewind.XXXXXXXX)
python3 -B "$q/stage.py" --force "$PWD" "$out/root"
python3 -B "$p/verify.py" --root "$out/root" --sources --self-test
bash "$p/build.sh" "$out/build" "$out/root"
python3 -B "$p/verify.py" --root "$out/root" --objects "$out/build" --sources --self-test
```

[rewind.log](rewind.log) records the restored 529-pin static replay.
[build.log](build.log) preserves the historical test failures, both
patched suites, and the first four clean Linux links.
[verify.log](verify.log) contains the comparison against these libraries.
An early isolated replay attempted to import the previous packet's
unlisted test helper [and failed](missing-module.log). The verifier now
uses a local one-bit read overlay. The log shortens the scratch path.

[joined.log](joined.log) combines a second cold build from the integrated
source projection and a fresh comparison of those four libraries on
the same Linux worker. It restores the 529 and 552 pins before building.
The output paths differed and all four ELF digests changed. The second
layout has 4,722 raw equal bytes. Its fixed bytes, field lists, supplied
placements, normalized unwind records, source locations and checked
roles agree with the first build. Both Linux verification passes reject
all 227 controls. Static replay of the saved rows does not reopen any
generated ELF. Pass `--objects` to recheck the live source graph, symbol
roles and the original negative comparisons.
