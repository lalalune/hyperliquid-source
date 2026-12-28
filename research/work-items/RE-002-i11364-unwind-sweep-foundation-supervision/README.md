# RE-002 #11364 and RE-001 #3906 · Settings and worker cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which protected calls in the four reconstructed setup functions share
cleanup? The previous comparisons recorded code and operands. This checks
compiler exception tables and call frame instructions against the node.

| Prior reconstruction | VA | Bytes | Fields | Object FDE bytes |
| --- | --- | ---: | ---: | ---: |
| [Restart threshold](../RE-001-node115-foundation-restart/) | 0x1562300 | 213 | 12 | 48 |
| [Settings initializer](../RE-001-node115-foundation-settings/) | 0x1568b20 | 600 | 19 | 60 |
| [Supervised thread](../RE-001-node115-foundation-supervision/) | 0x15d63c0 | 873 | 32 | 164 |
| [Task handoff](../RE-001-node115-foundation-handoff/) | 0x15d6730 | 1,733 | 63 | 84 |

## Findings

[Protected calls](edges.json) list region offset, length, landing address
and action. The restart path's reader at 0x1562352 lands at 0x15623b5.
It tests the allocation size before releasing the temporary path. For
settings, unwinding from the reader at 0x1568b84 reaches 0x1568d41 and
jumps directly to the size test at 0x1568d56. Unwinding after a returned
error takes the additional indirect drop at 0x1568d54. That drop has its
own two-byte protected region, action 1 and landing at 0x1568d72.

The thread launch at 0x15d6587 and its indirect call at 0x15d65a4 share
0x15d66d1. The plain task pair at 0x15d6a34 and 0x15d6a55 shares
0x15d6d20. The instrumented pair at 0x15d6bd5 and 0x15d6bf2 has a
different landing address, 0x15d6cdd, which jumps to 0x15d6d20. Treating
these two landings as interchangeable would lose the distinction in
the exception table. Both launchers reach 0x15d60b0 on the ordinary
path, with different labels at 0x469be7 and 0x469bfb.

## Reproduction and limits

The previous restart build failed because its root imported
`daily_liner` while the current restart reader uses `crate::file_read`.
The older map-helpers lock also fails to resolve the current base offline
with `--locked`. [Build script](build.sh) stages the one import change
and uses the current locked base to supply dependencies. The drivers
declare their own allocator. The allocator-enabled build supplies the
allocator and its dependencies separately from the ordinary base rlib.
The [log](offline.log) retains the failed staging attempts. No old packet
or lock was changed.

[Raw compiler records](records.json) use rustc 1.95.0, release ThinLTO,
overflow checks and saved objects. The 16-unit settings probe produced
the same code but four extra zero bytes at the end of the CFA program.
Four units reproduced the complete target frame. Both records are kept.
The discovery build also tried eight units (same padding) and one
(no candidate of the target size matching outside relocations).

[Replay](replay.py) checks the unplaced and target body digests against
the original four records. For symbol comparison it removes section
prefixes, terminal Rust hashes, anonymous constant hashes and LLVM
numeric suffixes. The anonymous constant ordinal remains significant.
The reference check uses the effective address, including the interior
callsite reference at task offset 351. At thread offset 42 the initial-exec
TLS load of CURRENT becomes a local-exec immediate of
−1,064. The comparator checks the seven-byte instruction including
the register, opcode and displacement. The other 125 fields have width
four. Final comparison masks no bytes. All six unwind fields match under
the repository comparison, including CFA padding.

The [ledger](results.tsv) adds four unwind verdicts for functions already
counted in the provisional Foundation code comparison. The settings
layout and opaque decoder, original dependencies, concrete metadata,
helper mismatches and unplaced data retain the limits in the linked
packets. No new function ownership or completion gate is claimed.

## Evidence

- Change types: non-ui
- Test results: [Offline checks](offline.log) include two object comparisons, six tests and the provisional inventory recount. Repository verification stopped at the existing EVM RPC packet mismatch.
- Proof of change: [Corruption controls](../../../tests/test_foundation_supervision_frames_115.py) change TLS, the callsite addend, a symbol, padding, source extent and the instrumented landing address.
- Runtime logs: [Offline build and replay output](offline.log). No captured program or launcher probe was executed.

From the repository root with the cached dependencies, run the following.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-supervision
out=$(mktemp -d)
bash "$p/build.sh" "$out/test"
python3 -B "$p/replay.py" --objects "$out/test"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_supervision_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
