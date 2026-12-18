# RE-001 #3906 · EpochState JSON time fallback

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored serde_json dependency. Source baseline
e673a5a506 with [user-sets](../RE-001-foundation-user-sets/).
The [staking set comparison](../RE-001-node115-staking-validator-set-json/)
reported 3495 vs 3820 bytes here. Can the state decoder recover the
whole reader, including both missing-time cases? Static analysis only.

## Observations

One full .text FDE at ELF VA 0x1f31850–0x1f3273c, exclusive end.
The frame header and FDE agree. Four E8 calls reach its entry.

| Caller FDE | Call sites |
|---|---|
| 0x1dbc110 | 0x1dbc1a7 |
| 0x1dc3220 | 0x1dc338e |
| 0x1ea22a0 | 0x1ea2a71, 0x1ea3658 |

The record description at 0x64201a8 points to the 33 bytes
"struct EpochState with 2 elements". The Expected vtable at
0x64261b0 has a method pointer at +24 resolving to 0x2773ef0.
That method references "struct EpochState" at 0x79c50f. The reader
uses validator_states at 0x4542f0 and start_time at 0x5d23da.
Calls at 0x1f31b95 and 0x1f31cbb both reach 0x2d58d30. Calls at
0x1f31bf8 and 0x1f31f19 both reach 0x1e3e040. The instructions
at 0x1f321b2 and 0x1f321fb load 0xf6401a into ECX and ESI.

## Interpretation and controls

The [stage](stage.py) changes only the serde default on start_time.
Time wraps the existing DateTime model, whose default has zero seconds
and nanoseconds and date word (1970 << 13) | (1 << 4) | 10. This
gives the observed constant at both sites. Without the field default
the same symbol has 4192 bytes and neither constant. This supports
the Unix epoch fallback for a missing field. The date parser in the
state probe is a stand-in. No full time parsing semantics are claimed.

The [comparison](census.py) checks all 16 post-ThinLTO state objects
across two builds. The full reader has 3506/3820 raw equal and
3480/3480 equal outside 85 four-byte PC32, PLT32 and GOTPCREL fields,
all with addend -4. One qualified comparison, zero raw-equal bodies.
It checks all linked destinations, relative GOT entries, resume PLT,
two Expected tables, description and panic data, CFI instructions
and 276 LSDA bytes. The read.rs panic Location differs at line
597 vs 570. The log records path suffix and column checks.
No other equal-size FDE passes the mask. One-byte shifts, extension,
truncation, redirections to the wrong reader and Expected vtable,
and 30,560 individual bit flips all fail the full check.

## Reproduce

Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), Python 3.12.3,
pyelftools 0.33 and GNU binutils. Use fresh output directories
from the repository root. The locked builds run offline.
Reuse the two user-sets outputs if already available. The captured
ELF and compiled probes are never executed.

```sh
set -eu
d=research/work-items/RE-001-foundation-epoch-default
for i in a b; do
    taskset -c 0-4 bash "$d/../RE-001-foundation-user-sets/build.sh" "work/user-sets-$i"
    taskset -c 0-4 bash "$d/build.sh" "work/epoch-$i"
done
python3 -B "$d/census.py" work/epoch-a work/epoch-b work/user-sets-a work/user-sets-b >work/epoch.log
cmp work/epoch.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1f31850 --stop-address=0x1f3273c artifacts/node/115/hl-node
```

Use --write to regenerate census.json and bodies.bin. Register on the
base with `python3 -B "$d/register.py"` and `make catalogue`.

## Remaining gaps

Of 18 distinct non-PLT function symbols referenced directly, 14
agree outside their own fields. This includes the 308-, 224- and
268-byte cleanups at 0x24aa0d0, 0x1d98050 and 0x1db90d0.
The other four sizes are 207 vs 102 at 0x1d75420, 1803 vs 1801 at
0x2d58d30, 317 vs 316 at 0x1e3e040 and 1000 vs 1065 at 0x2473280.
No helper, caller or twin credit. Indirect callees, transitive
relocations, unwind personality and whole-program placement remain
unproved. No gate change. Next isolate the two-byte difference in
the validator map reader at 0x2d58d30.
