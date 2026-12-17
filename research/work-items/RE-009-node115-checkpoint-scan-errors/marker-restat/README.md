# RE-009 #3910 storage • checkpoint metadata failure between reads

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b371adfde7e2c0a7b14666d12ec0ba66d2abedb8. ELF virtual addresses.

## Evidence

Change types: non-ui

Proof of change: Production discovery now uses a second metadata lookup
for the checkpoint directory and both completion markers. The parent
decoder checks 0x4468e8f, 0x44692a6 and 0x4469308 through slots 0x64e0928
and 0x64e0950. check.py verifies both complete FDE byte strings against
RE-009-node115-checkpoint-home-selection/records.json. At 0x1500a60
and 0x1500d20 the calls at +0x1d and +0x92 both resolve through
0x64e0930 to 0x5c9c810. The first error reaches the drop at +0x73
without checking mode. The second loads 0x64f01d8 at +0xa9 before drop.
Success masks with 0xf000 and compares with directory 0x4000 or regular
0x8000 at +0xc3. The second result determines type. Listing admission
itself remains unchanged.

Test results: Injecting ENOENT on the second marker lookup now yields
NoComplete with three cache checks, or success with two if the EVM
marker exists. Previously this lookup never occurred. A failed first
lookup yields two checks with no fallback file. First and second outer
failures now both yield Missing with zero and one checks respectively.
On the base the second outer ordinal instead hit the listing entry.
The same harness records the no-failure control. 41 debug and 41 release
tests passed, as did make verify catalogue-check during the change.

Runtime logs: before.log and after.log show strace 6.8 on rebuilt Rust
only, omitting metadata payloads and output pointers. Cases use separate
processes and synthetic files. tests.log and offline.log cover tests and
comparison. Run at repository root with the offline Cargo cache. Run
race.sh against the base for before.log. The VM used cached jemalloc
from diagnostic-construct, reproducible with deps.sh.

```sh
q=research/work-items/RE-009-node115-checkpoint-scan-errors/marker-restat
w=$(mktemp -d work/restat.XXXXXXXX)
bash "$q/deps.sh" "$w"
bash "$q/build.sh" "$w" "$w/deps"
python3 -B "$q/check.py" "$w" | diff "$q/offline.log" -
bash "$q/race.sh" | diff "$q/after.log" -
bash "$q/../scan-once/test.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Two ThinLTO builds of the production generic with an adapter-local
LazyLock and database argument parser agree. Each is 221 bytes versus
291 in the target. records.json indexes decoded compiler.hex. Each pairs
12 compiler fields with 12 of 13 target fields by operation, including
error cleanup and unwind. Target memcpy at +0x5a has no compiler peer.
Anonymous Once operands are paired by position only. No normalization,
registration, byte credit or acceptance gate. The prior 291-byte fixture
matches remain separate. Next isolate why the first metadata result
copies 176 bytes in the target and collapses in this specialization.
