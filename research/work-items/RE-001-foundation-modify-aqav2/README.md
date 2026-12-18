# RE-001 #3906 · ModifyAqav2 JSON variant reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored serde_json dependency. Static analysis
against the state harness in [firewall-entry](../RE-001-foundation-firewall-entry/).
Does the variant use the same token representation as the existing
[MessagePack model](../RE-002-node115-elf-rmp-action-readers/types/src/action.rs)?

## Observations

One .text FDE spans 0x1dfbbe0–0x1dfcc40, exclusive end, with a direct
call from 0x29450f2 in the FDE starting at 0x2944ea0. The description at
0x6422918 points to "struct variant ValidatorL1VoteAction::ModifyAqav2
with 5 elements". The Expected table at 0x6426590 points through slot +24
to 0x292d0d0. That method loads the 49-byte variant name at 0x7db199.
The field decoder at 0x28917d0 precedes a five-way switch at 0x5cfa10.

| Index | Key | Literal | Branch VA |
|---|---|---|---|
| 0 | token | 0x5d2a3e | 0x1dfbeb7 |
| 1 | technicalStaker | 0x5d639d | 0x1dfc03d |
| 2 | treasuryStaker | 0x5d63ac | 0x1dfbf8d |
| 3 | treasuryEvmAddress | 0x5d63ba | 0x1dfbfe5 |
| 4 | evmRebalanceContract | 0x5d63cc | 0x1dfbf35 |

The two number reads at 0x1dfbd4c and 0x1dfc329 reach 0x1d77620.
The sequence path also calls 0x1e3e180, 0x24a58f0 and twice 0x2425740.
Four cleanup calls reach 0x1d9b0d0.

## Interpretation and controls

The [stage](stage.py) changes only this variant's token field. A single
Unvalidated wrapper over usize produces 4192 bytes. The original double
wrapper through votes::Token produces 4146 under the same import limit.
This distinguishes code generation for the two models. The original
source typedef and the rest of the enum remain uncertain.

All 16 state objects agree across two builds. The [comparison](census.py)
checks 3878/4192 raw equal and 3864/3864 equal outside 82 four-byte PC32,
PLT32 and GOTPCREL fields with addend -4. It checks each linked destination,
the five signed jump offsets against object relocations, GOT, memcpy
GLOB_DAT, unwind PLT, Expected tables, keys and description. Panic path
prefixes differ and read.rs uses 597 vs 570 at column 9. CFI instructions
and 92 LSDA bytes agree. No other same-size FDE passes the layout mask.
The user-to-address and Expected table substitutions pass that mask and
fail the full check. A one-byte shift, extension, truncation and all
33,536 single-bit corruptions fail.

17 of 18 non-PLT direct helper symbols agree outside their own fields.
The local peek_error has 207 bytes vs 102. The checker separately verifies
the earlier [linked 102-byte body](../RE-002-node115-json-reader-error-copies-link/)
against 0x1d75420 and connects all 17 references from this reader,
EpochState and FirewallEntry to it. No new coverage for helpers or callers.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),
Python 3.12.3, pyelftools 0.33 and GNU binutils. Use fresh directories.
No execution of captured binaries or compiled probes.

```sh
set -eu
d=research/work-items/RE-001-foundation-modify-aqav2
for i in a b; do
    taskset -c 0-4 bash "$d/build.sh" "work/modify-$i"
done
taskset -c 0-4 bash "$d/build.sh" work/modify-neg --nested
python3 -B "$d/census.py" work/modify-a work/modify-b work/modify-neg >work/modify.log
cmp work/modify.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1dfbbe0 --stop-address=0x1dfcc40 artifacts/node/115/hl-node
```

Use --write to regenerate census.json and bodies.bin. Register on the
base with `python3 -B "$d/register.py"` and `make catalogue`.

## Remaining gaps

One relocation-qualified dependency window. Caller identity, transitive
helper relocations, actual runtime bindings, unwind personality and
whole-ELF placement remain open. No gate change.
