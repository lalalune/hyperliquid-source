# RE-011 #3922 · One permit future across three RPC handlers

Component evm-rpc. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c5ea6f6edc with the call-result checker. Can the same object that
implements the [timed acquire poll](../RE-011-i3922-permit-wait)
also account for cancellation and the nested Tokio destructors?

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7 and GNU c++filt. From the repository
root with the prior locked dependencies cached, use two fresh directories.
The release profile selects opt-level 3, 16 CGUs, ThinLTO and overflow
checks. The build uses the existing Rust source unchanged, including
Tokio 1.53.1 and tikv-jemallocator 0.6.0. No executables are run
from the comparison outputs or captures.

```sh
p=research/work-items/RE-011-i3922-permit-wait
d=research/work-items/RE-011-i3922-permit-cancellation
for out in work/permit15dir work/permit15other; do
  (export CARGO_TARGET_DIR="$PWD/$out" CARGO_BUILD_JOBS=3
   cd "$p/harness" &&
   cargo +1.95.0 rustc --release --offline --locked --bin permit -- \
     -Csave-temps --remap-path-prefix=evm_rpc/src/../../base=base)
done
python3 -B "$d/check_permit.py" work/permit15dir work/permit15other >work/permit-replay.log
cmp "$d/offline.log" work/permit-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write to refresh the comparison and --register to upsert the
single outer body via the existing evm-rpc shard helper.

## Evidence

- Change types: non-ui
- Proof of change: [Unplaced section](permit.bin) and [records](records.json) for the previously absent permit drop, ELF VA 0x29e1a70..0x29e1af4. The [checker](check_permit.py) selects the object defining the poll by symbol and matches its stored text before resolving local calls in that CGU.
- Test results: Both builds agree. The poll replay checks three state tables, five locations, three literals and the exception table. The new comparison rejects a short FDE, an opcode change, an omitted field and a redirect from acquire to timeout that survives masking.
- Runtime logs: [Offline results](offline.log) list all six drop FDEs, hashes, field counts, raw matches, LSDA lengths and the timer mismatch.

Each handler has exactly one direct call to 0x2a04070 and one to
0x29e1a70 within its FDE. Method assignments follow permit-wait.

| Handler | Start | Poll call | Cancellation call |
| --- | --- | --- | --- |
| eth_estimateGas | 0x2a225c0 | 0x2a227a5 | 0x2a23289 |
| eth_call | 0x2a2a0e0 | 0x2a2a2dd | 0x2a2b66a |
| eth_getLogs | 0x2a2cb70 | 0x2a2d528 | 0x2a2d9af |

The byte at +0x1f2 must equal 3 to enter cleanup. If +0x1d8 is 0,
0x29e1aac calls 0x29f5390 with +0x10. If +0x1d8 is 3 and +0x1d2
is 0, that same call receives +0xa0. With both nested bytes 3,
0x29e1ac1 calls 0x29e4430 with +0x108. Both normal return and
unwind clear +0x1d1 on that path and +0x1f1 on the outer path.
Those offsets agree with the poll's three suspension states and
the [simulation dispatch model](../RE-011-i3922-simulation-dispatch).

## Interpretation and limits

The actual Rust children are Semaphore::acquire_owned and its Tokio
Timeout. This binds the two formerly opaque release calls in the
ownership model. The poll also refers to the timed and timeout
destructors at 0x29ea4e0 and 0x29ead60. Their code and the Sleep
destructor at 0x29ed250 compare in the same build. They remain witnesses
because of existing registrations or shared base-library ownership.

Only 132 bytes are new. 119 agree raw and 116/116 agree outside four
four-byte PLT32 fields. CFA and all 16 LSDA bytes agree. The two
resume sites use the verified _Unwind_Resume jump slot. The checker
also validates GOTPCREL fields in witnesses and tests target-informed
placement separately from the unplaced comparisons. No claim of
recovered link layout or complete transitive helper equivalence.

Option of Timer at 0x29f0e60 measures 207 against 136 bytes here.
At +4 the compiler loads a qword and compares it to 2. Its call at
+57 names clear_entry. The captured code compares a dword at +4 and
calls through 0x64dfe40 at +12 (destination 0x5ceafd0). Both prefixes
are retained. The separate [Tokio packet](../RE-002-node115-tokio-runtime-drops-link)
has a match for that extent. It does not close the same-build gap.
Arc slow paths, semaphore internals, handler polls and the full
component denominator remain open. No gate change. Next compare
Timer in this object with the full-feature Tokio build.
