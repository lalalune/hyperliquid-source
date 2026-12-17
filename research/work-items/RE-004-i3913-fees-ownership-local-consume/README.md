# RE-004 #3913: implement the local fee job consumer and single-result cleanup

- Component: fees, through dependency-owned local classifier jobs; worker 27, round 8.
- Sole target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `120f09890` on `codex/verified-round8-27` after a successful fetch
  and clean-checkout branch switch. Earlier branches and packets are preserved.
- Claim: independent Rust implementation of two complete bodies with injected
  dependencies, instruction/LSDA-grounded tests and explicit compiled extent
  mismatches. No target execution, whole-component identity or gate request.

## Distinct unresolved direct edge

The split-TLS packet observes `0x35c6260` but explicitly leaves its exception
protocol open. It is the lowest-address unresolved executable helper in that
packet. The job-result packet adds its caller at `0x35cafc3`; neither prior
packet implements this body or its single-result unwind callee `0x36d3150`.
The final pre-commit fetch advanced origin/main to `9f249c301`; its new
fee-credit increment `14909416e` does not overlap either body. The previously
implemented `0x36d6d40` releases a **pair** of results and is not
this helper. The latch-notify packet concerns a different completion edge.

Checked all-branch issue history, current fee component paths/catalogue and
seed records, current Markdown/Rust packets and address-bearing registry rows.
No implementation/comparison for these two bodies was found. The residual
`twin-classes.json` lists `0x36d3150` with `0x36cdc50` and `0x3cedba0`; that is
an existing target-to-target structural lead, not a source-backed recovery.
The seed catalogue contains no inferred reference-address seeds. Other workers'
exchange funding/right-wake packet already addresses `0x5bc0de0`, so this
increment does not duplicate that alternative registry-completion work.

## Observations and complete body contract

All addresses are original ELF VAs; ends are exclusive. Actual FDEs are
`0x35c6260..0x35c63ed` (397 bytes) and `0x36d3150..0x36d3211` (193 bytes).
All 590 bytes decode contiguously; internal direct branches land on instruction
starts. `observations.json` retains complete call/branch edges, full unmasked
body hashes, relocation destinations and both LSDA call-site tables.
`selected.tsv` retains original instruction bytes for 67 semantic witnesses,
not whole dumps. Replay also authenticates caller E8 bytes at `0x3b88e10` and
`0x35cafc3`; this is a focused caller check, not an exhaustive xref census.

The local helper performs these operations:

1. Reads the byte at job+0x80; value 2 calls the missing-capture failure helper.
   It does **not** write sentinel 2. The queued callback's sentinel write must
   not be imported into this direct helper.
2. Dereferences the pointers at job+0x30 and +0x38, subtracting the second
   unsigned u64 from the first. Borrow calls the subtraction failure helper;
   equality is accepted as span zero. There is no signed-range interpretation.
3. Calls `0x3ebfdb0` with out, span, zero-extended incoming DL, two words from
   the object pointed to by job+0x40, job+0x20, job+0x28, and a pointer to a
   64-byte stack capture copied from job+0x48. Capture byte 56 is the tested
   byte; the final seven bytes are preserved by overlapping DWORD loads at
   job+0x81 and +0x84. DL is preserved, not Boolean-normalized with `& 1`.
4. On adapter return, reads/releases the old single result at job+0 and returns
   the incoming output pointer. The output record is produced by the adapter;
   this helper does not replace the old job record or release a second record.

The old word's classification is unsigned: 3 skips cleanup, 0/1/2/4 take the
single-record path, and other words use indirect payload cleanup. On the
single-record path, low32(word0)==2 or word1==0 suppresses release; otherwise
release receives (word2, word1, 0). On the indirect path, word1 is payload and
word2 points at `{optional destructor, size, alignment}`. A present destructor
runs before size/alignment are read. Nonzero size requests release; the third
argument is trailing_zeros(alignment) when alignment>size or alignment>=17,
and zero otherwise. Zero size suppresses release but not the destructor.
The standalone `0x36d3150` implements this same single-result cleanup.

LSDA connects the adapter call and **both** precondition failure calls to
`0x35c63d4`, which calls `0x36d3150` before `_Unwind_Resume`. A destructor
panic instead lands at `0x35c639f`, which requests allocation release and
resumes without retrying the destructor. The cleanup callee's own destructor
call lands at `0x36d31dc` with the same release-before-resume structure.
The consumer has a termination edge if its unwind cleanup itself fails.
Replay checks all five call-to-landing associations, retaining action indices
without claiming full personality/type-table recovery.

Dependency slots are bound through R_X86_64_RELATIVE entries: release
`0x64df4a0 -> 0x635de30`, missing capture `0x64df830 -> 0x1680c10`, subtraction
failure `0x64df848 -> 0x1681e40`, and unwind termination
`0x64df4c0 -> 0x1680cab`. These are call identities, not reconstructed allocator
or failure-runtime implementations. Names such as job/old result/capture are
inferences from layout and callers, not recovered source identifiers.

## Implementation and comparison

`local_consume.rs` is new MIT Rust without dependencies. `Job` preserves the
observed 0x88-byte input layout; `consume` packs all adapter arguments, checks
preconditions, invokes the injected adapter, releases the previous result and
returns the original output pointer. `cleanup` implements the complete
single-result cleanup body. Rust guards implement the observed cleanup on
panic, including release when an indirect destructor unwinds. These are actual
operations over supplied pointers and callbacks, not a release-decision table.
Only supplied Rust fixtures run. Nothing loads or invokes captured code.

The caller must supply valid readable pointers, valid owned variant payloads,
non-overlapping output/input and a non-unwinding release operation. Concurrent
mutation is outside this implementation's memory contract. Injected dependency
callbacks have explicit C/C-unwind interfaces; this is not a claim to reproduce
the captured private Rust calling convention, personality, failure messages or
binary link compatibility. Arithmetic controls outside known valid enum/Boolean
states are controls only, not claims that the runtime admits them.

Seven tests exercise full capture/tail preservation, byte flag forwarding,
zero/max span, both failed preconditions, no premature adapter call/output
write, single-record release, every small outer tag branch, zero size, optional
destructor, size/alignment boundaries, adapter unwind and destructor unwind.
They check call ordering and exactly-once cleanup. The static witnesses and
LSDA support these fixtures manually; this is not dynamic differential testing
against #115. Every one of the 67 selected instructions rejects a one-byte
mutation. Shortened FDE extents are rejected as boundary controls.

Replay builds twice in separate temporary directories with rustc 1.95.0,
`--edition=2021 --crate-type=lib --crate-name=fees_local_consume --emit=obj
-Copt-level=3 -Cpanic=unwind -Ccodegen-units=1 -Ctarget-cpu=x86-64`, remapping
repo paths to `/repo`. The two complete objects are equal. Complete candidate
symbol extents are compared without cropping, padding or normalization:

| Body | Target bytes | Candidate bytes | Result |
| --- | ---: | ---: | --- |
| consume / 0x35c6260 | 397 | 363 | extent mismatch |
| cleanup / 0x36d3150 | 193 | 203 | extent mismatch |

`comparison.json` retains source/object/body digests and these negative results.
No raw-equal function or normalized match is claimed. Outlined Rust guard code,
callback dependencies, relocations, vtables/data and whole-ELF identity remain
outside this two-symbol comparison; the candidates are not registered windows.

## Reproduce and verification

From repository root, no arguments or tracked-file writes:

```sh
python3 -B research/work-items/RE-004-i3913-fees-ownership-local-consume/replay.py
(cd research/work-items/RE-004-i3913-fees-ownership-local-consume && sha256sum -c MANIFEST.sha256)
```

Requirements: Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e 2026-04-14), Linux x86-64. Initial reading used GNU
objdump 2.42 `-d -Mintel` bounded to the two FDEs. No network, new dependencies
or captured-binary execution is required. Temporary builds go under ignored
`work/`; replay removes its temporary directory. No Cargo graph is invented.

`make -j2 doctor verify` and `make -j2 reproduce` passed; logs are
`work/round8-27-baseline.log` and `work/round8-27-reproduce.log`.
The first Rust test build failed E0606 because a fixture inferred `[i32;4]`;
its explicit u64 correction passed all seven tests. No failed build is hidden.
Final `make -j2 verify` also passed (10,062 manifests / 72,975 entries;
2,651 grandfathered rows), logged in `work/round8-27-final-verify.log`.
Focused replay output is retained in `offline.log`; full suite/catalogue
validation and any shared registration remain coordinator-owned.

Remaining gaps: actual adapter closure, exact caller ABI/codegen, allocator,
indirect destructor/vtable provenance, panic helper internals and full exception
personality. Next bounded question: close the private adapter ABI against its
full source build before substituting this implementation into the classifier.
This packet neither closes #3913 nor advances a full-scope gate.
