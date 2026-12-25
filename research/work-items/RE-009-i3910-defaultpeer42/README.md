# RE-009 #3910 · Two other initializers of the persisted bytecode default

**Both 535-byte callbacks can initialize the same static that Storage reads.**
Either caller can reach a winning force before the persisted decoder runs.
Static analysis establishes the shared path. It cannot say who wins in a
particular process. The decoder has a third adapter of its own, described
in [default34](../RE-009-i3910-default34/).

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The two [Foundation registrations](previous.json) at
`6c8e49ef0dc774a5656a14251c907e4bd627f446` were unchanged at replay on
`d4566b0aaf3c228b9e6c77965a486df9ebc61e9d`. See [preimages.log](preimages.log).
All ELF files were parsed as data. No node or compiled probe ran.

| Callback | Prior raw equality | Former masks | New raw equality | Added raw bytes |
| --- | ---: | ---: | ---: | ---: |
| `0x5b07eb0` | 484 / 535 | 16 | 535 / 535 | 51 |
| `0x5be6db0` | 489 / 535 | 15 | 535 / 535 | 46 |

The two proposals remove 31 four-byte masks, comparing 124 additional
bytes and increasing raw equality by 97. They preserve the complete previous
candidates, IDs, extents and Foundation ownership. The data, metadata,
helpers, four controls and [separate 547-byte callback](../RE-009-i3910-default42/)
are excluded from this credit. No Storage gate changes.

## How the value reaches Storage

[relationship.py](relationship.py) and [routes.json](routes.json) trace
the RELATIVE relocation at GOT `0x64e6c78` to writable cell `0x64fdfc0`.
Its 16-byte initial image agrees with the linked Rust static. The first
eight bytes are zero. State at +8 is 3 and the remaining four bytes are zero.
The three rows show two loads of this GOT cell, first into a preserved
register for the ready check and then into RDI on the cold path. Offsets
in the next two columns are decimal, relative to the caller.

| Caller | GOT fields | Call instruction | Adapter | Table | Slot +24 | Slot +32 |
| --- | --- | --- | --- | --- | --- | --- |
| `0x5468f60` | 276, 353 | +357 | `0x5b084ff` | `0x64bc940` | `0x5b09bd0` | `0x5b07eb0` |
| `0x433cc10` | 36, 403 | +407 | `0x5be7010` | `0x64bfa28` | `0x5be7060` | `0x5be6db0` |
| Storage `0x3916520` | 129, 717 | +721 | `0x435059c` | prior work | prior work | prior work |

* The 69-byte adapters check state again. On a nonzero value each captures
  the cell address, points RDI at cell +8, sets force to one and passes
  the capture through RDX and its own table through RCX. The common GOT
  slot `0x64df9f0` names the [futex Once](../RE-009-i3910-arguments-force/)
  at `0x5c87d50`. Low states 3 and 2 can claim running state 1 while
  preserving the waiter bit. The winner calls slot +32 at +244. Slot +24
  is an 18-byte shim that also names the same callback.
* Each callback takes the cell pointer from the capture, clears the capture
  and prepares the one-STOP legacy default. At +403 it calls its own
  nested hash initializer. The latter dispatches through a separate
  table at `0x64bc968` or `0x64bfa68`. Both 74-byte setters consume the
  pending value and move both halves of KECCAK_EMPTY. See the
  [vendored source](../../../src/node115-db/vendor/revm-bytecode-41.0.0/src/bytecode/mod.rs#L112).
* Each requests 128 bytes at +266, checks the result and copies the
  complete Arc allocation. At +358 it stores RAX through the captured
  pointer in RBX. On normal return the Once path publishes state zero
  at +250. A callback unwind enters +492 and exchanges state 2 at +500.
  The callers' normal edge reloads the Arc from the same cell and
  increments its strong count. Their call-site records have distinct
  landing pads at +364, +419 and +749 respectively.
* A scan over every possible rel32 field in the redacted .text accepts
  a reference only on a decoded instruction within an exterior FDE.
  There are 130 accepted references to this GOT entry in 38 FDEs.
  The two adapters receive 14 and 1 direct calls respectively across
  11 FDEs. Every one reloads this entry into RDI immediately before the
  call, with at most a save of EDX in between. The check excludes jumps
  past that reload, including decoded exception edges and three computed
  jumps in `0x54647c0`. Treating the first table as 256 entries gave a
  false edge into +13495, inside a decrement instruction. Its unsigned
  bound at +190 admits only indices 0 through 4. For the other two
  dispatches the check assumes a valid nonzero byte before decrement
  and conservatively includes all 255 resulting indices. This is a
  direct-reference census within the decoded model. It does not exclude
  arbitrary aliases, invalid inputs or transfers from unknown code.

## Disjoint placement

This is a retrospective experiment. The previous compiler matches,
addresses, constant values and exposed references were already known.
An exploratory read of the predecessor LSDA bound also exposed the
start of the first exception record. No metadata placement is claimed.
[predict.py](predict.py) consumes the compiler objects and exterior
references. It does not read the old node body digests or compare
candidate fields with the destinations being predicted. [outside.py](outside.py)
blanks all six complete 535-byte bodies, their FDE index entries, FDEs
and the LSDA gaps between surviving records. The four code bodies
studied in default42 are also unavailable. Redaction with 0xcc and
0x90 yields the same [forecast](forecast.json), pinned in [freeze.log](freeze.log).

1. Locate 69-byte compiler adapters by complete exterior FDE and opcode
   equality outside their own RELA words. Require the table header,
   both actual RELATIVE slots and a shim whose sole call names the
   selected callback. Match the outer and nested adapters through their
   shared once.rs Location (line 219, column 20) and Once slot. Both nested table methods have
   to agree on the once.rs (219, 49) and once_lock.rs (280, 52)
   Locations and unwrap targets.
2. Require a 30-byte static Bytes clone whose own LEA returns its
   five-method table. Check the two shared conversion slots and
   unique/drop method bodies. Across 56 such tables assume the nearest
   one preceding an adapter starts its local data group. Bound the
   group by the next table or the end of RELRO. Require both adapter
   tables and their linked source Locations inside this group.
3. Among compiler-qualified 175-, 180- and 194-byte Arc cleanup functions
   require exactly one per group with two references to the same
   futex.rs (91, 18) Location, literal and panic formatter. This selects
   `0x5b26eb0` and `0x5be7250`, both 194 bytes. The former diagnostic
   pair also occurs five times in `0x5acd160`, which calls the first
   hash helper five times. The latter static table has another user
   at `0x5be6a80+67`. Neither destructor has an exterior direct caller
   in this scan. Group locality is an assumption tested on these six copies.
   Another linker may group these tables differently.
4. Require the complete 32-byte empty hash once and recover the single
   STOP byte from an exterior delegation constructor. Intersect the
   allocation, failure, cleanup and resume references from two exterior
   constructors and the persisted decoder. Check the malloc role
   against the [allocator build](../RE-002-node115-jemalloc-source-link/)
   and the resume PLT entry against the ELF import. This assumes the
   probe's internal jemalloc name binds to the public allocator role.
5. Apply all 16 original PC-relative relocations per section using
   symbol value plus addend minus field address. [placed.bin](placed.bin)
   concatenates the two predictions. [comparison.json](comparison.json)
   records every observed field, disagreement, exception trial and
   helper comparison after the freeze.

## Dissent and limits

All 96 field values agree across six held-out copies. The four controls
at `0x22f3160`, `0x5be5d90`, `0x5be8830` and `0x5c3ca00` still differ by
20, 8, 8 and 8 opcode bytes from the primary compiler schedule. The last
three match the alternate three-unit schedule outside relocations.
The control destructor at `0x5be8ba0` has four extra trailing zero CFI
bytes recorded separately. Neither primary peer needs this adjustment.

All six callbacks agree with the complete compiler extent, CIE, personality,
CFI, six exception sites and 45-byte LSDA payload. The raw comparison also
covers three alignment bytes. Each predicted 8-byte header row and 52-byte
FDE uses the exterior index and frame neighbors. Both boundary hypotheses
were kept when the gap allowed more than one position. At `0x5b07eb0`
only the front placement `0x3f1668` agrees. The other peer has a single
candidate `0x3fd258`. The control at `0x5be8830` instead needs the rear
placement. The forecast does not determine every LSDA address uniquely.

[controls.json](controls.json) retains changed gates, tables, source
Locations, state and force slot plus blocked reads. Swapping the two
identical nested setter implementations leaves both forecasts invariant.
Using the other peer's data group passes a relocation-masked comparison
but fails raw comparison. The verifier challenges every proposed byte,
every field bit and all 648 metadata bytes. No original Cargo graph,
crate-version uniqueness, runtime call frequency or complete node build
is inferred.

## Replay

From the repository root with the #115 artifact present, use the Python
versions in [inputs.log](inputs.log). [verify.log](verify.log) records
the read-only check. The optional proposal requires an unused output path.

```sh
p=research/work-items/RE-009-i3910-defaultpeer42
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/BUILD.sha256"
python3 -B "$p/predict.py"
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --propose work/defaultpeer42-proposal.json
```

For independent regeneration use Linux x86-64 rustc 1.95.0 and a
populated offline Cargo cache. The [pinned inputs](BUILD.sha256)
are the existing [probe](../RE-002-node115-revm-bytecode-default/),
its lock and its allocator dependency. [objects.log](objects.log) pins
the crate inputs and linker objects. The revm-bytecode 41.0.0 source
file agrees with the vendored file in [inputs.log](inputs.log).
Preserve executable mode on collect.sh and all.sh. Use fresh paths.

```sh
t=$(mktemp -d)
bash "$p/build.sh" "$t/a"
bash "$p/build.sh" "$t/b"
python3 -B "$p/capture.py" "$t/a"
python3 -B "$p/capture.py" "$t/b"
python3 -B "$p/links.py" "$t/a/target/release/revm_bytecode_default_probe" \
    "$t/b/target/release/revm_bytecode_default_probe"
bash "$p/level-two.sh" "$t/a"
bash "$p/uses-opt.sh" "$t/a"
bash "$p/matrix.sh" "$t/a"
cmp "$p/uses.bin" "$t/a"/level-two/obj/*.uses-*.o
cmp "$p/uses-opt.bin" "$t/a"/uses-opt/obj/*.uses-*.o
cmp "$p/multi.bin" "$t/a"/units3/obj/*.uses-*-cgu.0.rcgu.o.rcgu.o
```

[lineage.py](lineage.py) replays the placements from both one-unit
objects. Their complete 535-byte sections agree, as do all relocation
roles and addends. The historical label identifies section 3 of uses.bin.
Section 5 of uses-opt.bin has a different symbol hash. Only the cleanup
operand refers to a function with different instruction bytes. Both
sets of six predictions agree in [lineage.log](lineage.log).

The two captured builds used separate source roots on existing Boat 09,
one core at nice 17. To test source relocation, also repeat from a second
copy of the seven inputs at the same relative paths. The PIEs differ in
the build ID, symbol and string tables with 29 equal allocated sections.
[links.log](links.log) retains the differing whole-image hashes and
name comparisons. Both produce [link.json](link.json). The default
one-unit object and changing only the final crate to opt-level 2 give
a 175-byte cleanup. Changing the uses crate to opt-level 2 gives an
identical 535-byte section and the 194-byte cleanup together. These
one-unit builds emit a 76-byte adapter with a static load. The separate
multi-unit build supplies the exterior 69-byte adapter and a 180-byte
cleanup. The 2-unit build emits a 547-byte callback. The 3-, 4- and
8-unit builds emit 535 bytes. No single tested link reproduced every
method at once. See [build.log](build.log), [rebuild.log](rebuild.log),
[level-two.log](level-two.log), [uses-opt.log](uses-opt.log),
[matrix.log](matrix.log) and [NOTICES](NOTICES).
