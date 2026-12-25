# RE-002 #3929 · #115 Zstandard context lifetime in RocksDB blob compression

Linux AMD64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `91fcc29cc492e69603a187bfca572386dc39fd7f`. This packet adds a static
verifier, its offline log, these findings and a relative checksum manifest.
Only the packet changes. No new text registration or gate credit.

## Observations

The [ingress census](../RE-002-node115-whole-dep-zstandard-proof/)
counts both free calls. The [section audit](../RE-002-i11364-lsda-section-audit/)
already parses exception metadata. Here we connect individual calls to
resource lifetimes across both FDEs of CompressBlobIfNeeded. The verifier
reads their actual CIE, PC spans and PC-relative LSDA links, resolves
the indirect personality to __gxx_personality_v0 and checks the PLT
relocations for _Unwind_Resume and __stack_chk_fail.

The registered RocksDB hot and cold source replays agree at all 2,890
bytes. Seven helper comparisons add 1,844 bytes with zero raw differences.
No masks. In the hot body, tags 7 and 64 branch to create at 0x5e21e10.
The returned pointer goes to R14. The other route clears R14. Both
dictionary calls pass R14 in RDI. A null R9 skips the CDict call.
A zero CDict result also falls through to usingDict. Its zero result
goes to 0x5e21d90. The nonzero route resizes and goes to 0x5e22156.
Both paths call StopWatchD2Ev before converging on the R14 test at
0x5e21df3, with Status construction on the zero route.

| Hot call class | Calls | Landing route |
| --- | ---: | --- |
| Includes compressBound, both dictionary calls and surrounding resizes | 56 | 0x5e22609 → 0x5e21ac0, destroy StopWatch at RBP−0x110 then test R14 |
| Includes Status construction after stopwatch destruction | 6 | 0x5e225fd → 0x5e21acc, test R14 directly |
| createCCtx | 1 | explicit zero landing field |
| Outside the five intervals, including freeCCtx | 4 | no call-site entry |

Both pads preserve RAX in RBX. The cold path skips freeCCtx for null
R14, otherwise passes R14 to the same helper as normal cleanup. After
the stack guard check it passes RBX to _Unwind_Resume. The only cold
interval covers that resume call with zero pad. The inferred distinction
is whether the stopwatch still needs destruction. Table coverage alone
does not imply that any particular C call can throw.

## Independent checks and limits

The five hot and one cold call ranges are a target-derived hypothesis
expressed as inclusive call ordinals in source layout order. The verifier
reconstructs offsets, lengths and pad fields from registered linked
instruction boundaries and cleanup destinations, then separately decodes
target ranges at return PC minus one. All 44 bytes match at 0x40dec7
and 0x40deeb. The negative control redirects the final range to the other
valid pad in memory. Length and ULEB validity survive but the dictionary
path loses stopwatch destruction and the same route checker rejects it.
This is a semantic cross-check using existing placements, not a fresh
compiler prediction of GCC range selection. No dynamic execution,
exception frequency, global dictionary state or whole-node claim.

Neither RE-002-node115-vendor-inventory nor RE-002-build-provenance JSON
mentions zstd or zstandard. Seed candidates are empty. The native
registry uses librocksdb-sys 0.11.0+8.1.1 and the
[Zstandard replay](../RE-002-node115-zstd-source-link/) uses zstd-sys
2.0.13+zstd.1.5.6 (crate SHA-256
`38ff0f21cfee8f97d94cef41359e0c89aa6113028ab0291aa8ca0038995a95aa`).
The registered 75-byte compressBound also matches a 1.5.7 census
candidate. The create body has a createCStream alias. These observations
cannot uniquely pin a wrapper, private fork, original flags or Cargo graph.
No new compilation. Source bytes come from the registered offline builds.

## Replay from repository root

Python 3 with Capstone and pyelftools. Run with the authenticated ELF.

```sh
set -e
p=research/work-items/RE-002-node115-dep-zstandard-compression-proof
python3 -B "$p/verify.py" >work/zd-replay.log
cmp "$p/offline.log" work/zd-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Boat's initial upstream update was interrupted. The three binary inputs
and two native registry files have no diff against the base. Unrelated
working-tree changes remain untouched. Before rebase on 7f21f18d2f, make doctor exited 0.
make verify exited 2 at verify_packets with "Packet file digest mismatch:
tools/blob_file_report_115.py". The isolated replay does not use that file.
