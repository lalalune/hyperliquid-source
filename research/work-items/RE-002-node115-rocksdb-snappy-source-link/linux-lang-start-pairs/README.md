# RE-002 #11391 · Linux runtime startup under ThinLTO

Foundation, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 779e76cf902efc32e16bda33e459c579e69f85c1.

## Reproduce

From the root, with the node FDE index and locked crates cached locally

    d=research/work-items/RE-002-node115-rocksdb-snappy-source-link/linux-lang-start-pairs
    python3 -B "$d/replay.py" >work/lang91
    cmp work/lang91 "$d/results.txt"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Use a dedicated work/rt91/deps directory. The script stages the supplied
MIT probe and Cargo inputs there. Offline Cargo builds the dependencies.
Direct rustc builds the four driver variants against the same release
rlibs with -O, 16 units and overflow checks. Only the off pair changes
-Clto. The System control removes the global allocator declaration.
The last control removes the retained Command::spawn function pointer.
No process is spawned by the probe. Neither probe nor node is run.
Tool versions (including Capstone on line one), nm sizes checked against
readelf -wf, linked function bytes and hashes appear in results.txt.
Independent builds with other link inputs may move addresses.

## Evidence

The gcc13-thread-entry adapter calls through 0x64e6c30 into FDE
[0x5c99970,0x5c9a045). The registry node115-rsc-5c99970 already
has a 1749-byte compiler section. This compares complete linked
functions from a small independent probe and isolates the previous
1739-byte observation with a single switch.

| Build | Bytes | Comparison |
|---|---:|---|
| ThinLTO and Jemalloc | 1749 | 1487 raw equal, 1389/1389 fixed bytes equal |
| LTO off | 1739 | extent mismatch |
| ThinLTO and System | 1686 | extent mismatch |
| ThinLTO without process reference | 1749 | 88 address fields versus 90, different code |

## Implementation and comparison

Decode both sides independently. Require identical field positions,
classes and consistent destinations on repeated references. Skip only
four bytes at each logged offset (74 RIP-relative operands, nine direct
calls and seven TLS fields including the relaxed R8 immediate at +26).
Local branches stay intact. Results list candidate and node destinations
in that order. These are observed pairs, without independent placement
credit. Flipping the entry, callback slot displacement or final call
opcode separately fails the fixed-byte comparison.

## Results and limitations

The ten-byte difference is reproducible by changing LTO alone here.
This supports the thin inference in docs/TOOLCHAINS.md over applying
the private-forks patch analysis's false setting globally. The build
plan should retain uncertainty about exact flags. This comparison
does not determine unit count, overflow settings, unique allocator
version or the original app's process usage. The process reference
can affect live std code even when the extent stays constant.
No new registration, full ELF equivalence or gate. Next check the
callback slot, argument cells and both cleanup calls independently,
including the native allocator's profiling configuration.
