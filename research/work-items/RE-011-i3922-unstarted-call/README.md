# RE-011 #3922 · Unstarted eth_call worker closure

Component evm-rpc. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on c950e84a5c and RE-011-i3922-simulation-jobs. The existing
RE-011-node115-eth-call-permit-lifetime packet traces stage 0.
This experiment compares the closure destructor it identified with
independently compiled Rust. MIT. No gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
binutils 2.42, pyelftools 0.33 and Capstone 5.0.7.

```sh
set -e
p=research/work-items/RE-011-i3922-unstarted-call
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/task.py" >work/unstarted.log
cmp "$p/offline.log" work/unstarted.log
objdump -d -Mintel --start-address=0x2a93550 --stop-address=0x2a93628 artifacts/node/115/hl-node
```

task.py appends retain.rs to the adjacent simulation-jobs harness
(SHA-256 9fb8b71d019c7734d1ccc7e0846e684aad0a0f868a47e904ab29988a70b76fd3).
Retaining an in-place drop pointer emits Work<true> as a separate function.
This is a standalone std-only object with no Cargo dependencies. Exact
compiler options are in offline.log. No linked program or capture runs.
Use --write to regenerate work.bin and records.json, --register for the
overlap-checked shard upsert.

## Evidence and limits

ELF VAs, ends exclusive. The eth_call poll reaches factory 0x2b3c190 at
0x2a2a524. Its LEA at 0x2b3c247 selects table 0x6449ab0 whose first
slot points to worker 0x2b215d0. The factory calls the measured drop at
0x2b3c404. The other path goes through 0x2a98dc0 and 0x2a97740 to the
tail jump at 0x2a977de. records.json preserves the checked edges.

The cleanup at [0x2a93550,0x2a93628) releases an Arc at +0x220 before
the input drop at 0x2a93575. The landing pad calls the same input
destructor at 0x2a935e4. Both resolve to 0x2aad690. See the separate
RE-011-i3922-input-drops tuple comparison. The normal path reads the
permit pointer at +0x228 and the count at +0x230. Zero skips the release
call. A nonzero count drives the byte lock and 0x5ce5310, then the Arc
decrement. An unwind path reaches the separate 0x2abdb30 permit drop.

Two builds agree. One new relocation-qualified FDE (0x1170140),
175/216 raw bytes and 172/172 outside eleven four-byte PLT32/GOTPCREL
fields. Each symbol has a consistent destination, including the four
GOT slots. The CFA and all nine LSDA rows compare, including the 60
exception bytes at 0x256050. The already registered permit at
[0x2abdb30,0x2abdbb1) also agrees with 105/129 raw, six fields, five
rows and 32 exception bytes. No second credit. Removing PhantomPinned
changes the work function to 228 bytes. Shortening, changing an opcode,
omitting a relocation and crossing the permit and input calls all fail.

The Arc labels, ordering and pinning are compiler models. The opaque
worker inputs, lock slow path and release helper bodies remain open in
this build. The observed edges do not prove cancellation timing or
scheduler behavior. Full vtable, placement and component coverage remain
open. Next compare 0x2a97740 including its stage-1 boxed error branch.
