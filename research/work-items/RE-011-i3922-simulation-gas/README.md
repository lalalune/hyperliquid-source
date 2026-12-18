# RE-011 #3922 · How much gas can the two simulations afford?

Component evm-rpc. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 85df34d5e8. Independent Rust, MIT. No gate change.

## Evidence

- Change types: non-ui
- Proof of change: [gas.rs](gas.rs) reproduces the complete allowance helper shared by the two simulation adapters. [records.json](records.json) retains caller bytes, FDE and exception records, compiler commands, masks, hashes and differences.
- Test results: Two independent builds agree. One out of 65 same-length text FDEs qualifies. Two source variants, truncated unwind range, opcode mutation and all omitted and redirected fields fail the relevant checks.
- Runtime logs: [offline.log](offline.log). Static analysis only. No captured executable or probe was run.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and GNU binutils 2.42. From the repository root with
ruint-macro 1.2.1 in the Cargo archive cache, run

```sh
set -e
mkdir -p work
d=research/work-items/RE-011-i3922-simulation-gas
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/rebuild.py" >work/gas.log
cmp "$d/offline.log" work/gas.log
for p in 2a2fd10:2a2ffd3 294e890:294ef80 2a07040:2a098a7 2a098b0:2a0acb9; do
    objdump -d -Mintel --start-address=0x${p%:*} --stop-address=0x${p#*:} artifacts/node/115/hl-node
done
```

[rebuild.py](rebuild.py) verifies both published crate digests, extracts
them under work/ and builds them directly using rustc. The macro checksum
is in the [sv2 lock](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock).
The [division packet](../RE-002-node115-ruint-div-link/) supplies the
ruint 1.20.0 archive, MIT notice and placement evidence. The full sv2
scratch build lacked ark-ec in the offline index. This probe needs only
ruint and its macro. No node Cargo graph is inferred. The probe reuses
the allocator declaration in [stage.rs](../RE-011-i3922-task-stages/stage.rs)
and code ownership layout in [output.rs](../RE-011-i3922-call-result/output.rs).
Use --write to refresh the comparison and --register to upsert the single
gas window. All binary addresses below are ELF VAs with exclusive ends.

## Observations

The [eth_call path](../RE-011-eth-call-path-115/) identified subtraction,
an indirect arithmetic operation and an upper bound. A scan for E8 rel32
in .text followed by decoding the enclosing FDE finds exactly two direct
calls to 0x2a2fd10. Both pass the simulation context previously located
by its constructor and cleanup. This specific pairing and the adapter
argument layouts motivate allocating the outer calculation to evm-rpc.
Neither dependency helper receives new credit. Indirect callers and
original source module names remain open.

| Caller | Site | Result, context, transaction offsets from rsp | Cleanup landing pad |
| --- | --- | --- | --- |
| 0x2a07040 | 0x2a0772e | 0xe0, 0x968, 0xa00 | 0x2a095d4 |
| 0x2a098b0 | 0x2a0a5cc | 0x410, 0x378, 0x610 | 0x2a0aaec |

Both OR the words at transaction +0x50 and +0x58 and bypass the call on
zero. Both compare the returned tag with 1. The second also bypasses
the call for a nonzero word at rsp+0x198. The FDE at 0x2a2fd10..0x2a2ffd3
decodes to 158 instructions with three calls and no LSDA.

| Site | Compiler field offset | Reference and interpretation |
| --- | --- | --- |
| 0x2a2fd44 | 53 | PLT32 to 0x294e890 with a 20-byte key from transaction +0xe8 |
| 0x2a2fe24 | 278 | GOTPCREL 0x64e4fa8 to 0x5bde820 when the owned code reference reaches zero |
| 0x2a2ff7a | 620 | GOTPCREL 0x64dfb80 to 0x144dde0 for four-limb unsigned division |

The lookup at 0x294e890..0x294ef80 stores tag 0 or 1 at +0 and ends
its reply with a 32-bit store at +0x58. It uses the context at +0x90
on a path calling 0x43c8f80 via slot 0x64e6460. Other direct lookup
sites are 0x2a046d8, 0x2a075c9 and 0x2a301c7. The local lookup function
is solely an ABI boundary with an unresolved Rust import. Its six-byte
forwarder earns no comparison against the 1,776-byte target.

## Inference and controls

The matching model uses a fallible interface with an uninhabited error
and optional account. It consumes the first four limbs for tag 1 and
uses zero otherwise (0x2a2fda2). The code at 0x2a2fe3a subtracts the
four limbs at transaction +0x60. Either final borrow at 0x2a2fe91 or
0x2a2fe9d yields tag 1 with the requested value followed by available
funds. Exact equality yields zero remaining funds. With no borrow,
the helper returns tag 0 and the floor of the remaining funds divided
by the 128-bit price. The zero divisor branch at 0x2a2ff4c returns zero.
Any nonzero quotient limb above the low word selects u64::MAX at
0x2a2ff98..0x2a2ffa9. The exact enum, opaque fields, backing database
and correspondence to source-level names remain hypotheses.

[gas.bin](gas.bin) is the 707-byte unplaced compiler body. 696 bytes
agree raw and 695/695 outside the three four-byte RELA operands.
Each uses addend -4. Recomputing displacements using the observed call
destinations and checking ELF relative slots gives all 707 bytes. This
is target-informed placement. Each eight-byte displacement perturbation
survives masking and fails placement. Advancing the address field by one
changes bytes 25 and 36. Reversing the error pair gives 716 bytes.

One codegen unit reproduced the outer body but emitted 5,684 bytes for
division. A ThinLTO executable object experiment shortened the outer
body to 705 bytes with direct helper calls. The 16-unit rlib build
reproduces both helpers including CFA, the Arc LSDA and the division
packet's unplaced body and 36 relocation shapes. The verifier replays
the prior placements. It does not independently derive the entire
panic data graph or establish global link layout. No component-wide
denominator or identity claim. Next reconstruct the cache hit, miss and
insertion paths at 0x294e890 and compare the backing call at 0x294ea51.

## Independent check with the published REVM layout

[integrated.rs](integrated.rs) replaces the opaque context and lookup
boundary with revm-database 41.0.0 CacheDB and Database::basic, including
its Address, AccountInfo, balance and bytecode. The backing DatabaseRef
operation is an unresolved import. The three unused trait methods are
outside the probe. With the repository's locked
[wave 3 graph](../RE-002-node115-thinlto-wave3-census/w3_revm41/Cargo.toml)
and its ruint 1.18.0, this yields the same unplaced caller as 1.20.0.
Consequently the outer body alone cannot distinguish these revisions.
The division witness above provides that additional constraint.

With the wave dependencies already cached, replay [integrated.log](integrated.log)
from the repository root with

```sh
d=research/work-items/RE-011-i3922-simulation-gas
python3 -B "$d/integrated.py" >work/gas-revm.log
cmp "$d/integrated.log" work/gas-revm.log
```

[integrated.py](integrated.py) builds the two dependencies offline with
Cargo 1.95.0 --locked -j4. It uses 16 codegen units, -O, overflow checks,
an LLVM inlining threshold of 450 and import instruction limit 2000.
Two separate object builds check the actual PLT32 cross-object symbol
against the emitted CacheDB::basic definition. The 0x294ea51 slot
points to the [prior EvmDb::basic_ref comparison](../RE-011-node115-evm-identity-batch-8/).
This corroborates the call chain without crediting the intermediate lookup.
CacheDB::basic itself measures 1,736 versus 1,776 bytes in this build.

## Cache growth below the lookup

A second window follows the same lookup's miss path. At 0x294ea22
the comparison against zero at context+0x28 guards a branch to
0x294eed5. The growth call at 0x294eee7 supplies the table at +0x18,
one additional entry, the hasher at +0x38 and flag 1. It calls through
0x64e6c88, whose relative relocation identifies 0x4efcfc0. Control
returns to 0x294ea2d before the backing read.

[reserve.rs](reserve.rs) uses the published Cache.accounts map and
DbAccount. The driver requests both insertion and fallible growth.
Other key types exercise the same capacity constructor and keep it
out of line. They receive no credit. Run this after integrated.py
has built the locked dependencies in work/i3922-gas-wave41.

```sh
d=research/work-items/RE-011-i3922-simulation-gas
python3 -B "$d/reserve.py" >work/gas-reserve.log
cmp "$d/reserve.log" work/gas-reserve.log
```

[reserve.py](reserve.py) uses rustc 1.95.0 with 16 codegen units,
ThinLTO, -O, overflow checks, panic abort, inline hint threshold 290
and import instruction limit 2000. The hint and abort settings follow
the [table growth experiment](../RE-002-node115-hashbrown-rate-growth-link/).
A no-op linker retains compiler objects with save-temps. The control
using --emit=obj instead produces 1,705 bytes, including an out-of-line
capacity overflow path. These are local build choices. Neither the
node panic strategy nor a complete dependency revision follows.

[reserve.log](reserve.log) and [reserve.json](reserve.json) give the
results of two builds. The unplaced [compiler body](reserve.bin)
matches 1,675/1,727 bytes in 0x4efcfc0..0x4efd67f, with zero differences
outside 13 fields. This is the sole qualifying equal-length FDE. No
LSDA is present. The direct call at +107 reaches the same object's
428-byte capacity constructor, which matches 0x4ef94a0..0x4ef964c
outside seven fields. The constructor is already registered and is
excluded. GLOB_DAT entries verify memcpy, memmove and memset. The
checker also verifies the foldhash storage, allocator and panic GOT
addends, 16 bytes of 0x80, the 28-byte overflow text and the source
descriptor at 0x641cc98. Its pointer resolves to the compiler's
hashbrown-0.16.1 path at 0x43acee with line 37 and column 40.
All field placements reproduce both bodies. Individual displacements
shifted by eight bytes fail placement. This window is charged to
dependencies. The stored map contents, dynamic allocations and lookup
implementation remain outside this comparison.
