# RE-008 #3928 · EpochTracker writers for staking

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component staking. Can one record explain both stakes writers, their
different treatment of epoch_values and their calls into CValidatorStakes?

## Observed boundaries and results

ELF VAs, exclusive ends. Each caller and each compared FDE is disassembled
from its own unwind start. Verify its E8 displacement and the six-byte
stakes literal at 0x60cb4b. The JSON caller also writes colon-space with
a single store at 0x2c7a02d. The first extent ends six trap bytes before
the second. FDEs 0xd52878 and 0xd528b4 have zero augmentation data and
no LSDA. CFI instruction streams including padding agree.

| Caller and site | Target | Format inferred | Raw equal | Unmasked equal | CFI |
|---|---|---|---:|---:|---:|
| 0x2c79fa0 at 0x2c7a041 | 0x2753f90..0x27541da | pretty JSON | 500/586 | 498/498 | 43 |
| 0x2cea160 at 0x2cea227 | 0x27541e0..0x2754579 | MessagePack | 826/921 | 825/825 | 63 |

Both write epoch_values, current, period, n_keep and current_round in
order. The JSON writer calls 0x274c9c0 at 0x2754034 for EpochValues
and 0x276fba0 at 0x2754099 for CValidatorStakes. MessagePack inlines
the two keys initial_round and round_to_val at 0x5f6d51 and 0x5f6d5e,
calls 0x21f7460 at 0x27543fc for the collection and calls 0x276fdd0
at 0x2754443 for current. The three record calls bind actual object
symbols with 573, 552 and 800 bytes respectively. The child bodies
agree outside their own relocation fields. They are already covered.
No child or twin credit here.

## Interpretation and controls

tracker.rs adds the two nested records to the project's licensed
RE-008-node115-staking-record-writers harness at 185d036ee3.
It reuses that packet's CValidatorStakes, hybrid map and address types.
The names and tuple wrappers follow the decoder model. The earlier
staking-byte-sequences packet also matched an EpochTracker visitor for
that value type. The new result concerns only these two output functions.
Nine other staking writers reproduced during exploration have upstream
owners in 185d036ee3. Only the two new FDEs enter fp-staking.

Two independent builds reproduce the full records and bodies. Substituting
u64 for initial_round, period and current_round leaves the 586 JSON bytes
unchanged but gives a 930-byte MessagePack function. This rejects that
combination under the recorded build. It does not recover nominal types.
Reject a one-byte truncation, a shifted target, an opcode flip and removal
of each individual mask. bodies.bin concatenates unlinked compiler
bodies. census.json preserves per-body hashes, symbols, relocations,
instruction bytes at references, destinations, child checks and unwind
streams. The 1,507 bytes include 1,326 raw-equal positions. Both windows
are relocation-qualified. Neither is raw-equal.

## Relocations and gaps

Mask only 15 PC32, 28 PLT32 and three GOTPCREL fields, four bytes each
with addend -4, at decoded instruction operands. Resolve GOT slots
0x64e0b08, 0x64df730 and 0x64df520 through ELF RELATIVE addends to
0x5c54800, 0x1680e60 and 0x1681da0. Check keys and the panic literal
against object data. For the two panic Locations check the source path
suffix and line/column words at 0x6433bb0 and 0x643b6d0. The path
prefixes and lengths differ. Do not claim full data identity.

Native destinations are observed, not linker predictions. The JSON
period entry helper is 251 compiled bytes versus 252 at 0x25b9d40.
The MessagePack collector is 997 versus 2,120 at 0x21f7460. write_str
is 1,270 versus 1,184 and write_uint is 1,966 versus 658. Other equal
helper lengths alone do not imply equal code. No virtual call observed
in these two extents. CIEs, global placement, complete helper, data and
vtable identity, the ownership denominator and the component gate remain
open. Next compare the round map iterator with RE-002-i3929-rmp-seq-layouts.

## Static reproduction

Linux x86-64, rustc 1.95.0, pyelftools 0.33, Capstone 5.0.7. The locked
vendored manifest uses serde 1.0.229, serde_json 1.0.154, rmp-serde
1.3.0, release opt-level 3, overflow checks, 16 codegen units and ThinLTO.
The build script copies the harness and resolves local patch paths
against this checkout. No node or generated probe is run.

```sh
p=research/work-items/RE-008-staking-tracker-writers
d=$(mktemp -d work/tracker-writers-XXXXXXXX)
for i in first second primitive; do bash "$p/build.sh" "$d/$i" "$i"; done
python3 -B "$p/census.py" "$d/first" "$d/second" "$d/primitive"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2753f90 --stop-address=0x2754579 artifacts/node/115/hl-node
```

To regenerate, append --write to the census command, then run
`python3 -B "$p/register.py"` and `make catalogue`. The adapter uses
register_census_delta and shard_byte_windows on the two rows.
