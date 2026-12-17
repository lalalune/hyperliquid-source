# RE-002 #3929 | Shared native callees of vendor Hyper and hyper-fork on #115

Linux x86-64 ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and catalogue snapshot `b7afab26968638c5f50e58fd5f8796fe725a398a`.
Scope is the vendored-crates family and its fork boundaries. No implementation
bytes or gates claimed.

## Finding

Two populations of callers with distinct Hyper location records converge
on **seven identical native entry addresses**. The table gives existing
catalogue interpretations for these callees. The new evidence is the
caller attribution and direct machine edges. See [offline.log](offline.log)
for E8 bytes, caller FDE starts, branch targets, location loads and calls.

| ELF entry | Catalogue interpretation |
| --- | --- |
| 0x248f460 | h2 StreamRef poll_reset |
| 0x2490100 | h2 StreamRef poll_capacity |
| 0x2491ab0 | h2 StreamRef reserve_capacity |
| 0x2491c20 | h2 StreamRef capacity |
| 0x5cdfa50 | Tokio TcpStream poll_read_priv |
| 0x5cdfc90 | Tokio TcpStream poll_write_priv |
| 0x5cf2650 | Tokio Registration poll_io |

For example, the **uncovered** FDE [0x2a1bda0,0x2a1c6a5) has conditional
paths passing hyper-fork src/proto/h2/mod.rs positions 193:21 and 151:21
to Option expect_failed. Calls at 0x2a1bdd4 and 0x2a1be47 resolve to
0x248f460. The adjacent registered FDE [0x2a1c6b0,0x2a1cff0) has vendor
hyper positions 161:25, 194:21 and 152:21 in that module and calls the same
address at 0x2a1c6e0 and 0x2a1c755. The callee passes h2
src/proto/streams/streams.rs 1241:47 at 0x248f648 to Result unwrap_failed.
The catalogue has competing 0.3.26 and 0.4.11 candidates for poll_reset.
Sharing one destination constrains a future link without selecting a version.
The 2,309-byte fork caller is a rebuild lead only. No new registerable window.

## Evidence

- Change types: non-ui
- Test results: make doctor and make verify passed before analysis. Doctor
  reports exact rebuild unavailable. Replay below uses Python 3.12.3,
  pyelftools 0.32, Capstone 5.0.7, GNU readelf 2.42 and rustc 1.95.0
  (59807616e1fa2540724bfbac14d7976d7e4a3860, LLVM 22.1.2).
- Proof of change: 4,550 prefiltered sites yield 3,541 conditional paths
  across 2,369 FDEs. 3,192 calls carry 744 vendor coordinates from 72
  directories and 349 carry 153 coordinates from five forks. 48 FDEs
  mix directories, including ten mixing vendor and fork. Restricting each
  endpoint to one observed directory yields 236 direct calls across 32
  ordered directory pairs. The seven shared targets all overlap prior
  windows in [catalogue.log](catalogue.log).
- Runtime logs: offline static comparison only. The first two lines per
  helper after its counts give node and probe bytes with decimal disp32
  offsets, hexadecimal reference addresses and RELATIVE addends (0 for
  no relocation). The corrupt-input test zeros the branch displacement
  at 0x141f89b in memory and requires loss of the original witness.

Run at the repository root. Neither ELF is executed. The catalogue check
is separate because its snapshot can change on subsequent revisions.

```sh
set -e
P=research/work-items/RE-002-node115-whole-dep-vendored-crates-proof
rustc +1.95.0 -O $P/probe.rs -o work/vendor_probe
python3 $P/verify.py work/vendor_probe >work/vendor_replay
diff -u $P/offline.log work/vendor_replay
python3 $P/verify.py work/vendor_probe --catalogue >work/vendor_catalogue
grep '^catalogue' work/vendor_catalogue | diff -u $P/catalogue.log -
(cd $P && sha256sum -c MANIFEST.sha256)
```

## Method and limits

The verifier rechecks the inventory directory/version map against build
provenance and checks each provenance directory offset and compiler comment
in the ELF. Exact path slices (absolute or relative), RELATIVE relocations
from .data.rel.ro to .rodata and positive u32 line/column pairs yield
5,101 vendor and 712 fork records spanning all 131 and eight directories.
The 18 checksummed candidate names reproduce the inventory's 190 distinct
versioned coordinates by directory. This does not revalidate archive contents,
rebuild the dependencies or identify private edits, flags or a Cargo lock.

The independently written Rust probe links four named sysroot helpers.
Its two functions call all four via relocated slots. Compare complete
readelf -wf node ranges to probe symbol bodies masking only RIP-relative
disp32 fields on both sides. All four agree after masking and none agree
raw. Check the bounds format bytes separately. Other transitive formatter
and panic dependencies remain open. The location argument registers follow
the x86-64 probe call convention. These helpers already have registered
comparisons in the std-assert, sysroot-call and sysroot-shared-bindings packets.

Search .text for FF15 calls to the four resolved GOT slots preceded within
48 bytes by RIP LEA to the corresponding register. Decode from each FDE
entry, follow local direct branches and fallthrough, stopping at selected
failure sites, returns, indirect jumps and traps. Require a reachable
conditional jump into a straight-line setup with no intervening write to
the location register. Check direct E8 displacements independently against
the other tagged FDE entry. Add --all to emit every row. The compact log
includes one example per directory, all cross-call endpoints and mixed
vendor/fork FDEs, plus a digest of all ordered rows with LF terminators.

This is a structural CFG approximation. Ordinary calls may fail to return,
branch predicates may be infeasible and indirect dispatch or landing pads
can hide paths. 1,009 prefilter candidates did not meet the stricter test.
Inlining, generic instantiation, folding and caller tracking can move
locations across ownership boundaries. A single observed directory is
a source association only. Even 0x156bca0 mixes hyper-fork and http-0.2.12.
Next compare the uncovered caller against licensed fork-base candidates
with both poll_reset edges held fixed and independently check its other
relocations and private behavior.
