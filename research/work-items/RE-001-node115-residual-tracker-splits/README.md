# RE-001 #3929 Tracker map splits with 96- and 80-byte rows

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static question. Can the 48-byte bridge map split probe explain three
unattributed tracker splits after accounting for their different strides?

## Observations

Each parent adds 24 to RSI and passes the cutoff by address to a complete
1,276-byte FDE. Each body calls a tree splitter and a wrapped deque
partition helper. The 96-byte instance scales index times three by 32.
Both 80-byte instances scale index times five by 16. Their tree helper
pair and partition helper coincide. Their two vector calls, two iterator
cleanup calls and final map cleanup use distinct targets.

| Parent call | Start..end exclusive | Partition | Stride | Raw | Outside fields |
|---|---|---|---:|---:|---:|
| 0x28ad950 | 0x2dd0650..0x2dd0b4c | 0x24c4810 | 96 | 1198 | 1196/1196 |
| 0x28ac4d0 | 0x2dd1180..0x2dd167c | 0x24c4620 | 80 | 1197 | 1196/1196 |
| 0x28acf10 | 0x2dd1680..0x2dd1b7c | 0x24c4620 | 80 | 1198 | 1196/1196 |

See RE-008-node115-consensus-low-ring-lower-bound for the 96-byte
partition and RE-010-node115-digest-tracker for the two 80-byte caller
paths. The latter packet describes the replacement with the suffix and
the unsigned cutoff comparisons. Assign the shared base L1Map method
to foundation following RE-010-i3912-direct-action-serializers. Tracker
roles are inferred from callers. The probe does not establish the
concrete row names or fields.

## Probe and controls

Reuse the independent MIT RE-011-i3917-bridge-fde-wave7 harness with
six or four extra u64 words in the entry. The type name Entry40 stays
unchanged in the probe. Its payload is a layout model only. The probe
calls split_off, including rechecking both resulting trees for conversion
to a deque below 32 rows. The inherited tests cover split boundaries,
order, tree conversion and partially consumed iterator destruction.

Two clean builds agree. bodies.bin holds **two** unlinked symbols.
The last two records intentionally reference the same 80-byte-row symbol.
They cover distinct FDE placements. Five bindings differ at +523, +633,
+798, +850 and +1258. comparison.json includes full raw target strings,
all symbol operands, masks and observed destinations. Each body has nine
PLT32, eight GOTPCREL and three PC32 operands of four bytes with addend
-4. Using the observed destinations and S+A-P yields unique full matches.
This checks placement consistency and does not independently resolve the
linker symbols. The 48-byte-row bridge body at 0x3cecbf0 and opposite
stride build both fail. Every low-bit mutation fails stable comparison
or destination binding. A one-byte unwind range change fails.

## Reproduce

Linux x86-64, Python 3, Capstone, pyelftools and locked Rust 1.95.0
ThinLTO builds with 16 codegen units, overflow checks and jemallocator.
The build script records all flags and the exact source change. Only
independent tests run. From repository root use fresh directories.

    set -eo pipefail
    p=research/work-items/RE-001-node115-residual-tracker-splits
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh" work/split-left
    bash "$p/build.sh" work/split-right
    python3 "$p/check.py" work/split-left work/split-right | diff -u "$p/offline.log" -
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Append --register to check.py for initial registration and run make catalogue.

## Gaps

All three normalized CIEs and 57-byte LSDAs agree. Each object CFA
program is 72 bytes against 68 in the target. The difference consists
of four trailing padding bytes. Exact FDE identity remains open.
No additional parent, helper, GOT, data, panic-location or vtable credit.
Next compare the 0x23766d0 and 0x236f460 vector specializations to
identify the distinct nested row layouts.
