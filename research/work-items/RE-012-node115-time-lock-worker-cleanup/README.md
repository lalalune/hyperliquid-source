# RE-012 #3927 · How does the time-lock worker release its two paths?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f76d25817eaab07dd958aff5a4357b6742f64e3d. Static ELF virtual
addresses, exclusive ends. The [inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv)
attributes this private callee to the worker by its incoming call.

## Evidence

* In the worker FDE 0x5a35f50..0x5a39623, 0x5a39608 passes RSP+0x160
  to the call at 0x5a39610. Execution resumes unwinding through 0x63f0a50.
  The calls at 0x5a39007 and 0x5a392d8 pass RSP+0x178 directly to
  0x5a515f0. The 24-byte offset agrees with the exceptional release
  in 0x5a51980..0x5a51a73, which advances RBX by 24 at 0x5a51a59
  before calling 0x5a515f0 at 0x5a51a60.
* The pair reads pointer and length at +8 and +16. The second path
  at +24 is skipped for the signed-minimum sentinel. Both paths call
  through 0x64e0a28 to [remove_file_if_exists](../RE-009-node115-file-utils/README.md)
  at 0x1502b80. Tag 1 triggers an indirect error release through slot
  zero. Nonzero capacities release the allocation through 0x64df4a0
  to 0x635de30. The second normal release is a tail jump at 0x5a51a13.
  The last call through 0x64df4c0 reaches 0x1680cab on double unwind.
* The nested optional cleanup spans 0x5a515f0..0x5a5166c. Its registry
  entry already uses the masked twin of 0x15393c0. Redirecting the
  paired cleanup there fails the call-target control. Only 0x5a51980
  is new.

## Implementation and comparison

[worker.rs](worker.rs) models an owned path guard and an optional second
guard. The existing [backend](../RE-001-node115-foundation-curl/backend.rs)
supplies an opaque Rust result boundary. Its placeholder behavior is
excluded. The model uses the real anyhow 1.0.86 error destructor and
tikv-jemallocator 0.6.0 from the locked directory probe. A separate
exploratory extern Rust declaration for removal gave 232 and 115 bytes
with one codegen unit, missing the normal tail jumps. No credit for it.

[census.py](census.py) checks complete unique FDEs and complete STT_FUNC
sections, decoded CFI and LSDA bytes. [census.json](census.json) records
target bytes, unwind data, caller sites and every object relocation.
[bodies.bin](bodies.bin) contains the two unplaced bodies in record order.
Each PLT32 or GOTPCREL writes the checked destination minus the address
of the four-byte field minus four. Each byte flipped at bit zero,
each destination shifted by one, and both shortened and extended
objects fail comparison. [offline.log](offline.log) records two builds
agreeing on both bodies. Raw equality is 212/243 and 112/124 bytes.
Outside the ten and four fields 203/203 and 108/108 bytes agree.
After placement all 243 and 124 bytes agree.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
LLVM 22.1.2, Capstone 5.0.7 and pyelftools 0.33. Use fresh directories.
The first build in the loop can be reused from the projections packet.
No captured or rebuilt program runs.

```sh
set -eu
q=research/work-items/RE-012-node115-time-lock-worker-cleanup
for x in A B; do
    bash "$q/../RE-012-node115-node-time-lock-directory/projections/build.sh" "work/h82$x"
    bash "$q/build.sh" "work/w82$x" "work/h82$x"
done
for opt in '' -O; do
    python3 -B $opt "$q/census.py" work/w82A work/w82B >work/replay-worker82
    cmp "$q/offline.log" work/replay-worker82
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Registration uses `python3 -B "$q/register.py"` and `make catalogue`.

## Results and limitations

One new relocation-qualified node-runtime window. The worker itself,
the original type names, the actual error vtables, linked unwind layout
and whole-component identity remain open. No gate change. Next compare
the inlined worker releases at 0x5a36461 and 0x5a364be against this model.
