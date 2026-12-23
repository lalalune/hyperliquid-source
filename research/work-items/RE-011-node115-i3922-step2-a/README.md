# RE-011 · #3922 · Archive point read and unwind destinations

Component `evm-rpc`, lalalune/hyperliquid-source #3922. Linux x86-64 node
#115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original checkout `b796ac147b2f6bf74a207912dc972869861e0ea7`. MIT probes.
All changes are local to this evidence packet. Addresses are ELF virtual
addresses before load bias, with exclusive ends.

Which destructor does the block selector need when construction of the
point task, submission of the task or polling its handle unwinds? Can these
calls, the nested state tables and the database handle release be placed
from compiler relocations without reading the corresponding operands?

## Evidence

- Change types: non-ui
- Proof of change: The previous [selector](../RE-011-i3922-store-block-at/README.md)
  already had 821/894 equal bytes and a synthetic child. The original
  756-byte lead was stale. [Archive joins](../RE-009-node115-archive-joins/README.md)
  compared the reader separately with different locations.
  [Wave 4](../RE-009-i3910-storage-relocations-wave4/README.md) left 15
  fields in that poll and three in the point and nested destructors.
  [Wave 3](../RE-009-i3910-storage-relocations-wave3/README.md) left one
  field at the reader destructor, registered as a table destructor twin.
  This rebuild places the remaining 38 fields across those five bodies,
  including all 19 in the selector. It also checks the actual exceptional
  edges from compiler call-site records and retains a failing combined selector.
- Test results: Two offline serial builds, byte comparisons, four Rust
  tests per build, and a local-handle control. [Replay log](offline.log)
  and [compiler records](records.json) include the observed failures.
  Shared repository checks belong to the coordinator.
- Runtime logs: [offline.log](offline.log) covers the independent Rust
  tests and static comparisons. No captured executable ran.

### Measured bytes

| Function | VA interval | Unplaced | Registered at base | Placed | Object fields |
|---|---|---:|---:|---:|---:|
| Selector, separate build | 0x2a0bf50..0x2a0c2ce | 821 | 821 | 894 | 19 |
| Point poll | 0x2a191e0..0x2a195a7 | 857 | 909 | 967 | 28 |
| Point future drop | 0x29e6c90..0x29e6d7b | 207 | 227 | 235 | 7 |
| Background future drop | 0x29ec2f0..0x29ec34f | 87 | 91 | 95 | 2 |
| Reader drop | 0x29f5570..0x29f55a2 | 42 | 46 | 50 | 2 |
| Five previously counted bodies | | 2,014 | 2,094 | 2,241 | 58 |

Zero unplaced raw-equal functions, five relocation-qualified and five
equal after placement. The 147 additional agreeing bytes relative to
the pinned registry include 73 in the RPC selector and 74 in storage
and its Rust core dependencies. Zero new windows, zero registry edits,
no progress or gate request. The rejected combined selector is another
candidate for the first row and earns no credit. The twin check also
earns no credit.

At intake the active registry and shards contained 168 first-party RPC
windows covering 190,369 bytes. The fp-evm-rpc shard alone included
135 first-party rows and 152 dependency rows. The previous
[i3922 pair A](../RE-011-node115-i3922-pair-a/README.md) and
[pair B](../RE-011-node115-i3922-pair-b/README.md) concern response copy
and error construction. The [request IP](../RE-011-i3922-request-ip/README.md)
cross-check already covered substituting IpAddr. The intervening
[call-target inventory](../RE-011-i3922-evm-rpc-call-targets/README.md)
records target references. Its vtable updates through
`9399f2ea19666cb6a844538f691cfa87da205e80` leave this comparison open.
The seed catalogue has no address items. No network or submission.

## Observations

The caller at 0x2a0c08e enters 0x2a191e0. The normal ready path drops
the point future at 0x2a0c151. Its exceptional counterpart starts at
0x2a0c2ae, calls 0x29e6c90 at 0x2a0c2b4 and marks +0xf1 as 2.
The three nested sites differ in the ownership they have to clean up.

| Throwing call | Landing pad | Observed cleanup on fallthrough |
|---|---|---|
| 0x2a1926c format | 0x2a19527 | Pass rsp+0x90 to 0x29f5570 at 0x2a19532 and skip nested cleanup |
| 0x2a1934e spawn | 0x2a19539 | Mark inner state 2 and call 0x29ec2f0 at 0x2a19572 |
| 0x2a1936f join poll | 0x2a19543 | Try the 0xcc → 0x84 exchange, call slot +0x20 on failure, then take the same inner cleanup |

The latter two paths conditionally release the label at +0x30. All three
set +0xb9 to 2 before resuming unwinding at 0x2a19596. The compiler
LSDA sections match 64, 84 and 24 bytes at 0x24ec60, 0x2502f8 and
0x24c408. All 25 site intervals and their landing pads are checked
against instruction boundaries. The four paths in `cleanup` follow
unconditional jumps and take conditional fallthrough, recording the
other branch destinations. This is static evidence of cleanup routing.
It does not prove that a given worker operation actually unwinds.

The 50-byte body and its twin at 0x3d545e0 both release the vector
via 0x64df4a0 and tail-call through 0x64e20f0 on the last strong count.
The latter slot resolves to 0x1697b60. They agree after re-encoding
both references at each base. Substituting the twin for the actual
0x2a19532 call still fails. The compiler's reader destructor reference
and its landing pad support the reader role here. Identical code alone
cannot distinguish the private Rust types.

## Rebuild and placement

From the repository root, with the installed Rust 1.95.0 toolchain,
Linux taskset, Python 3.14.10, pyelftools 0.33 and Capstone 5.0.7, run

```sh
set -eu
p=research/work-items/RE-011-node115-i3922-step2-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

[compose.py](compose.py) takes the selector, row layout and conversion
from the existing selector probe, the point operation from
`src/node115-db/archive-block/async_reader.rs`, and the task wrapper
and ReaderError from the [range harness](../RE-011-i3922-store-range/README.md).
It preserves the observed source coordinates by spacing and remapping
the generated files. [probe.rs](probe.rs) uses a synthetic synchronous
lookup, the actual Tokio blocking queue and a tagged IpAddr context.
The allocator declaration comes from the pair A probe. [owned.rs](owned.rs)
keeps the Arc release across a crate boundary. Its Database payload is
opaque. [tests.rs](tests.rs) uses the system allocator and injects both
row tags, missing heights, a worker panic, queued cancellation and
resumption, including 0 and u64::MAX. Pending as a selector returns
absence without a runtime. A pending task retains its reader clone even
after the handle is dropped, until the queued worker runs.

[build.sh](build.sh) invokes rustc directly, one CPU, edition 2021 for
the consumers, -O, overflow checks, ThinLTO, 16 codegen units for the
combined probe and one for the isolated selector. The no-op linker keeps
post-LTO ET_REL objects without linking allocator imports. Vendored
Tokio 1.53.1 with rt, pin-project-lite 0.2.19 and anyhow 1.0.86 follow
the range harness lock. [inputs.json](inputs.json) pins the selected
sources and dependency source trees. [witnesses.json](witnesses.json)
pins the historical source slices and disjoint target symbols. Replay
uses these files independently of current registration order and HEAD.
[test.sh](test.sh) builds a separate test executable. All temporary
outputs live under work/i3922-step2-a and are reclaimed between builds.

[verify.py](verify.py) checks whole STT_FUNC sizes and FDEs from the
authenticated ELF header index. It applies four-byte PC32, PLT32 and
GOTPCREL fields as S + A − P. A is −4 except for the second table LEA
in each poll, where A is 12. No operand is excluded in the placed
comparison. Runtime GOT slots must be unique RELATIVE references to
the pinned helper VA. memcpy and _Unwind_Resume use dynamic symbols
and the PLT jump. Direct destinations are role assignments from existing
windows. Recomputing the displacements tests those assignments, with
no claim of discovering generic instantiations uniquely from their names.

The two complete PC32 table contributions (40 and 32 bytes) have unique
aligned placements at 0x6012a4 and 0x6012fc. The format template is
the full 22-byte object symbol at 0x43f12f. Source Locations are found
by the literal and RELATIVE pointer plus length, line and column.
Each base/src/lu.rs record has four matches. The separate range poll
at 0x2a0acc0 selects 0x6443d58 at 0x2a0afc9 and 0x6443d70 at
0x2a0b1e4 and 0x2a0b1f8. All other copies fail placement at the point
poll. The frame programs agree with four extra trailing DW_CFA_nop
bytes in the compiler's point record. Full CIE/ELF identity is open.

## Negative results and limits

The [local Arc control](control.json) uses Arc<u64> as in the range
harness. Its point drop has two direct PLT32 calls and is 233 bytes.
The external database type produces two GOTPCREL references at offsets
80 and 132, recovering the full 235 bytes. Controls also reject every
single-byte low-bit change, each omitted or shifted field, truncation
and extension, 14 alternate destinations and changed LSDA bytes.

The combined build's selector is **915 bytes against 894**. It directly
references the matched reader once and its matched destructor twice.
The separate selector still uses the older opaque fetch future and E32.
Placing its three edges checks the proposed bindings across builds.
The two builds have not yielded one continuously matching compilation.
The reader's out-of-line helpers, dynamic task dispatch, actual storage,
drop of the database payload, and RPC wire results remain outside scope.
The next comparison should isolate how the owned ReaderError affects
the selector's post-await merge while retaining the real point future.
