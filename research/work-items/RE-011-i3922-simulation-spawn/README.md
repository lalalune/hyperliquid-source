# RE-011 #3922 · Tokio task creation for simulations and archive reads

Component evm-rpc, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e0247d89ff. Can one Tokio build explain both simulation factories
and the smaller archive-range factory reached from fee history and logs?
MIT probes. Dependencies retain their own licenses. Static only.

## Evidence

- Change types: non-ui
- Proof of change: [Records](records.json) give three complete FDEs absent from the base registry, eight supporting bodies, original and compiler hashes, raw differences, masks, call sites, task tables and unwind records. [spawn.bin](spawn.bin) holds the three unplaced compiler sections in record order.
- Test results: Two builds agree. Eight codegen units give the correct extents but change the instruction at +639 or +681. The checker rejects a shortened frame, an opcode flip, a missing relocation, and separately crossed task table, work and cell references.
- Runtime logs: [Offline comparison](offline.log). Neither the linked probes nor either captured executable ran.

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0 (59807616e).
Use fresh output directories. Only the locked fetches require network access.

```sh
set -e
d=research/work-items/RE-011-i3922-simulation-spawn
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-foundation-blocking/Cargo.toml
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-i3922-permit-wait/harness/Cargo.toml
for dir in work/spawn16a work/spawn16b; do bash "$d/build.sh" "$dir"; done
for dir in work/spawn16a work/spawn16b; do bash "$d/range.sh" "$dir"; done
python3 -B "$d/spawn.py" work/spawn16a work/spawn16b >work/spawn16.log
cmp "$d/offline.log" work/spawn16.log
for pair in 2b3c190:2b3c46c 2b3a8c0:2b3ab9c 2b3daa0:2b3dda3; do
  objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
```

The two existing lockfiles above have SHA-256
`0d93dc24e13c3e08c68a49538b361d5c0f0cdb4c9bc9ff3e851b78108c03712e`
and `3fbd54cd3efa5593320cf9cb49f086c3dce9d04c4e502ee791e5c7a7058c2de9`.
The first supplies Tokio 1.53.1 (full and parking_lot), the second
tikv-jemallocator 0.6.0. The probe compiles with ThinLTO, -O, overflow
checks, three codegen units, v0 symbols and LLVM cold callsite threshold
45. The comparison uses saved post-LTO objects. Use --write to reproduce
the binary and records and --register for the evm-rpc shard upsert.

## Observations

ELF VAs, exclusive ends. Each caller has one direct call to the listed
factory. Each factory has 12 LSDA call-site rows. The compiler's frame
program, exception sites and filters pass the shared eth-call-visitor
comparison. All three use CIE 0x103d604.

| Prior route | Call | Factory | FDE | LSDA | Table |
| --- | --- | --- | --- | --- | --- |
| eth_call | 0x2a2a524 | 0x2b3c190..0x2b3c46c | 0x11829e4 | 0x265edc | 0x6449ab0 |
| eth_estimateGas | 0x2a229e9 | 0x2b3a8c0..0x2b3ab9c | 0x1182810 | 0x265c0c | 0x644a1e0 |
| inclusive range | 0x2a0afd5 | 0x2b3daa0..0x2b3dda3 | 0x1182bb8 | 0x2661ac | 0x64494c0 |

The [job cancellation](../RE-011-i3922-simulation-jobs) and
[archive range](../RE-011-i3922-store-range) packets establish the
caller assignments. At 0x2b3c1d5 the ID increment loops on zero. The
0x240-byte input copied at 0x2b3c22c becomes part of a 0x300-byte
allocation with state 0xcc. At 0x2b3db2c..0x2b3db52 three 16-byte
loads and a final word instead move a 56-byte capture into a task
that requests 0x100 bytes. Both layouts use alignment 128. Each
factory calls through 0x64e7718 to 0x5cf5100. Failure formatting uses
the same 33 bytes at 0x431a60. The unwind path tries to change 0xcc
to 0x84 before falling back to slot +32.

All three compiler tables have seven R_X86_64_64 entries with addend
zero. The target RELATIVE bindings and compiler callback roles are
recorded separately. The three trailing words are (656,32,48) for the
simulations and (120,32,48) for the archive. The simulation deallocators
0x2b2d080 and 0x2b2d170 reach their respective cells 0x2a98dc0 and
0x2a940a0. Those cells share trailer 0x2ab8fe0. The same build also
matches handle drop 0x2ab55b0 and schedule 0x2b2d620. The archive deallocator 0x2b2d530 also matches. All eight are
witnesses only.

## Interpretation and limits

The [simulation probe](probe.rs) uses the existing jobs Work layout
(harness SHA-256 `9fb8b71d019c7734d1ccc7e0846e684aad0a0f868a47e904ab29988a70b76fd3`).
The [range probe](range.rs) adapts the store-range reader layout.
The worker computations are opaque. Keeping a pointer to io::Error drop
and varying the codegen partition tests the passing convention. With eight
units the error cleanup passes a loaded value (8b) where the target passes
a stack address (8d). These settings do not identify the original build.

The three Tokio dependency windows cover 2,235 target bytes, 1,975
raw equal and 1,975/1,975 outside 65 four-byte PC32, PLT32 or GOTPCREL
fields. No other bytes are masked. There are zero raw-identical windows
and two distinct unplaced bodies totaling 1,503 bytes. The simulation
twins differ in linked table, closure cleanup and cell references.
Substituting the other factory's bindings still passes masking. Explicit
placement with the observed target addresses rejects all three swaps.
This is a target-informed check, with no independent link prediction
or additional first-party credit.

Five of seven slot bodies per table differ in extent. Four are five-byte
forwarders in these objects. The log
lists separate helper gaps including work, reader, error, archive cell
and both stage bodies. Imported memcpy and the unwind PLT are checked
by name. Resolved GOT addresses do not prove their implementations.
Whole-image relocation, helper identity, exact private types, worker
behavior and the component denominator remain open. No gate change.
Next test whether inlining the raw callbacks reproduces the two
674-byte join-interest drops at 0x2b1a8a0 and 0x2b1ad20.
