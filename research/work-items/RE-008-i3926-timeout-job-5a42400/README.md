# RE-008 #3926 · Timeout ring job cleanup at 0x5a42400

Consensus, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference f8b2d5e869. Static, offline. Six new FDEs from three distinct compiler bodies.
No gate change.

## Evidence

[The inventory](../RE-008-node115-consensus-owned-inventory/candidates.tsv)
listed this as caller-only. The [ring join](../RE-008-node115-block-certificate-caller/ring-join/)
and [worker](../RE-008-node115-block-certificate-caller/stolen-ring/)
locate the job for the second physical span of timeout certificate
verification. The [log](offline.log) retains linked ELF VAs, instruction
bytes and full FDE hashes. The checker disassembles each selected caller and worker
through its end before extracting the sites.

* In [0x59defb0,0x59df570), the job starts at rsp+80 and 0x59df023
  initializes rsp+136 to 0x2f. The queue pair at 0x59df0ad..0x59df0c2
  uses 0x5663bf0 and that job address. The worker [0x5663bf0,0x5663f50)
  reads and replaces the result tag at +56 and exchanges the latch
  word at +136. The parent reads the result at 0x59df2e7.
* During unwind the parent tests the other result against 0x2e and
  conditionally calls 0x5a4da30 at 0x59df531. The separate call to
  0x5a42400 at 0x59df540 passes rsp+80. Both callees reproduce in
  one link with the same 46-variant error declaration.
* In [0x5a42400,0x5a4250a), 0x2f bypasses destruction. Values below it
  take the completed arm. Within that arm 0x2e needs no release, 0x10
  releases two allocations at relative offsets 8 and 32 from the result,
  and 0x13 and 0x20 release one at 8. The ordinary release paths check
  for zero capacity. The worker loads 0x31 into bpl at 0x5663f35 and branches
  back to the result replacement at 0x5663cf6. This panic tag
  selects a boxed payload with data at job+64 and vtable at job+72.
  The indirect drop at 0x5a4245f is conditional on the first vtable word.
  Its LSDA region [92,97) lands at offset 213, where the size and
  alignment words govern deallocation before resuming unwind.

## All six caller paths

Each join stores 0x2f at the stack job base plus its result offset,
loads a particular worker address and has direct calls to both an
ordinary QcError destructor and the job cleanup. The worker reads that
same offset and calls the corresponding [timeout bridge](../RE-008-tc-parallel-abort-115/).
All three workers load 0x31 on their exception paths (0x5663f35,
0x5665051 and 0x56612c5) and jump back to their respective replacement
blocks. Separate Rust constructors in [build.sh](build.sh) emit 0x2f,
0x2e and 0x31 for waiting, success and panic. The last writes the two
payload words at +8 and +16. The drop comparison alone would allow
any tag greater than 0x2f to reach that arm.

These checks establish the consensus association of both copies
independently of the code similarity.

| Join entry | Cleanup call | Worker | Bridge | Job offset on stack | Result offset in job |
| --- | --- | --- | --- | ---: | ---: |
| 0x59defb0 | 0x59df540 | 0x5663bf0 | 0x5b37b70 | 80 | 56 |
| 0x544b280 | 0x544b82e | 0x5663bf0 | 0x5b37b70 | 240 | 56 |
| 0x59e4d50 | 0x59e5295 | 0x5664ce0 | 0x5b37b70 | 80 | 80 |
| 0x54517c0 | 0x5451d48 | 0x5664ce0 | 0x5b37b70 | 80 | 80 |
| 0x59e6a90 | 0x59e6fd5 | 0x5660fb0 | 0x5b3bd10 | 80 | 72 |
| 0x54532c0 | 0x5453818 | 0x5660fb0 | 0x5b3bd10 | 80 | 72 |

The [inline span](../RE-008-node115-block-certificate-caller/stolen-inline/)
and outer jobs differ at seven capture-relative displacements.
The pointer-pair case also has a 22-byte prefix after the pushes.
For a present capture, 0x5a5933b and 0x5a59343 store 8 and 0 at +24
and +32. Worker 0x5660fb0 consumes the first word, loads the pair at
0x5660feb and 0x5660fef and passes both to 0x5b3bd10. Taking the
remaining mutable slice of pointer pairs on drop reproduces those
stores. The emptied slice has an aligned dangling pointer. Compare
[Rayon DrainProducer](../../../src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0/src/vec.rs).
This establishes a compatible layout, leaving the original producer
type open.

## Inference and comparison

[task.rs](task.rs) models the tag as an outer job outcome around
`Result<(), QcError>`. This is consistent with the three cases in
[Rayon core](../../../src/net-utils/vendor/rayon-core-1.12.1/src/job.rs)
and the two levels of dispatch. The closure and latch are layout
stand-ins with no drop effect. Their field types, scheduling semantics
and exact generic identity remain open. No claim is made for invalid
Rust discriminants. [build.sh](build.sh) takes the declarations from
the [existing error model](../RE-008-node115-consensus-qc-error-drop-cgu16-bytes/)
and uses the batch 23 sized allocator. This is a specialization for
the timeout verification result. No Rayon implementation is compiled
into this probe.

| Complete ELF interval | Bytes | Raw equal | Outside relocations |
| --- | ---: | ---: | ---: |
| 0x5a42400..0x5a4250a | 266 | 251 | 246/246 |
| 0x56277c0..0x56278ca | 266 | 251 | 246/246 |
| 0x5a3c610..0x5a3c71a | 266 | 252 | 246/246 |
| 0x5621b30..0x5621c3a | 266 | 251 | 246/246 |
| 0x5a59330..0x5a59450 | 288 | 274 | 268/268 |
| 0x5641640..0x5641760 | 288 | 273 | 268/268 |
| 0x5a4da30..0x5a4da95 | 101 | 95 | 93/93 |
| 0x56365d0..0x5636635 | 101 | 95 | 93/93 |

The first six rows cover 1,640 target bytes, 1,552 raw equal and
1,520/1,520 equal outside the 30 fields. Each pair shares a single
compiler section in the byte pool. The two previously registered error
destructors receive no new credit. [bodies.bin](bodies.bin) holds unlinked
compiler sections and [census.json](census.json) records offsets, masks
and raw differences. The object and probe match the target outside
four-byte relocation fields. The 266-byte jobs have GOTPCREL offsets 140, 172,
203 and 254 to 0x64df4a0 (RELATIVE to 0x635de30) and PLT32 offset 262
to 0x63f0a50 (JUMP_SLOT for _Unwind_Resume). The 288-byte jobs shift all five offsets by 22. Placing these edges with
addend −4 reproduces all bytes. CIE, CFA and LSDA agree under the
repository unwind comparator in both builds. No concrete panic vtable
or payload destructor has been recovered. Placement does not establish
the final linker layout or the allocator implementation.

At inline threshold 320, default cold inlining yields 235 and 257
bytes. With three roots and the default general threshold, one trial
factored out the shared result, leaving 9, 9 and 31 bytes. Raising the LLVM cold call
threshold to 400 retains the exceptional deallocation in the job.
Exchanging the owned variant 0x13 with 0x12 leaves both extents intact
and changes only offset 68 in each 266-byte job, 90 in each 288-byte job and 24
in the standalone error.
All fail comparison. Swapping the equal-length outer and inline bodies also fails. A bit flip at each byte fails exact placement,
including within masks. Both one-byte extent changes fail as well.

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Direct rustc builds
use ThinLTO, 16 codegen units and checked overflow. The link permits
unresolved allocator symbols for inspection. No probe or capture runs.

```sh
set -eu
p=research/work-items/RE-008-i3926-timeout-job-5a42400
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in g h; do
    d=work/it82/$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The join and worker are xref evidence only. The next question is
whether one closure and latch layout also reproduces the worker's
result replacement and publication sequence.
