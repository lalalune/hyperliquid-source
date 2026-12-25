# RE-009 #3910 · Storage callers in six vendor groups

Linux x86-64 node #115 only. The comparison image is
`artifacts/node/115/hl-node` at SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The previous registry is
`a75b51a99d25661bbe74bc854e1bbaf11841283f`.
All addresses are ELF virtual addresses, with exclusive ends.

## What changed

The [proposal](proposal.py) replaces 15 complete compiler-backed candidates.
Eleven retain Foundation ownership and four retain EVM ownership. The
Storage relationship comes from their callers. No code extent moves.
[previous.json](previous.json) retains all previous candidates, including
their earlier versions and masks. All 41 [inputs](INPUTS.sha256) had the
same Git blob as at the stated baseline.

| Start | Inferred role | Bytes | Object equal | Prior equal | Proposed equal | Newly placed | Open |
|---|---|---:|---:|---:|---:|---:|---:|
| 0x1607710 | Base64 FastPortable encoder | 1376 | 1304 | 1304 | 1376 | 18 | 0 |
| 0x16955d0 | Column family map destructor | 255 | 239 | 239 | 255 | 4 | 0 |
| 0x1698e30 | Checkpoint property shard sorter | 335 | 293 | 293 | 335 | 11 | 0 |
| 0x2320550 | Saved path string vector Debug | 205 | 189 | 201 | 205 | 1 | 0 |
| 0x3244cc0 | MessagePack U256 visitor | 2236 | 2084 | 2148 | 2228 | 20 | 2 |
| 0x3d517e0 | MessagePack unsigned writer | 626 | 605 | 605 | 626 | 8 | 0 |
| 0x3d9ea90 | Saved path string vector Debug | 205 | 190 | 201 | 205 | 1 | 0 |
| 0x3dc2360 | Database option lifetimes | 639 | 605 | 605 | 639 | 9 | 0 |
| 0x3dd6870 | Column family CString collection | 214 | 190 | 190 | 214 | 6 | 0 |
| 0x435059c | Default bytecode OnceLock initialization | 69 | 57 | 61 | 69 | 2 | 0 |
| 0x4545340 | Database error Debug | 177 | 153 | 165 | 177 | 3 | 0 |
| 0x57e9100 | Database error Debug | 177 | 155 | 166 | 177 | 3 | 0 |
| 0x5b3e950 | Saved path string vector Debug | 205 | 191 | 202 | 205 | 1 | 0 |
| 0x5c409d0 | Column family handle map collector | 416 | 390 | 390 | 416 | 9 | 0 |
| 0x5c66fe0 | Byte-vector reservation | 111 | 101 | 107 | 111 | 1 | 0 |
| Total | | 7246 | 6746 | 6877 | 7238 | 97 | 2 |

The proposed gain is **361 raw equal bytes**. All 6,714 bytes outside
compiler fields agree. The previous candidates had 6,850 comparable bytes
and 99 open four-byte fields. The new comparison has 7,238 comparable
bytes and two open fields. All comparable bytes agree in each stage.
[comparison.json](comparison.json) records the three stages and the first
forecast with raw differences. [placed.bin](placed.bin) contains the
proposed bodies in table order. The 131 resolved fields comprise 45 PC32,
40 PLT32 and 46 GOTPCREL operands. Each uses signed 32-bit little-endian
`S + A - P`, including the switch table addend 896 and string addend -2.

## Prediction and controls

[templates.py](templates.py) projects the original ET_REL bodies, their
zero-valued fields and relocation descriptors. No earlier linked candidate
supplies operands. The Rust 1.95.0 [probe](harness/src/main.rs) reproduced
12 of the 15 whole templates, totaling 3,968 bytes. Three inherited bodies
use the published MessagePack writer, [account reader](../RE-009-i3910-account-link/)
and [family open](../RE-009-i3910-family-link/) compiler evidence. Their
existing bytes and fields are rechecked, including the zero bytes of
both failed predictions. The investigation was retrospective. Earlier
work described some of the targets, including the writer and OnceLock
family. The sealed predictor does not consume their assigned addresses.

[outside.py](outside.py) removes all 15 bodies together before searching
for callers, matching helpers or reading bindings. It also hides 15 search
rows inferred from the ends of preceding FDEs, the 15 frame gaps and all
five intervening exception intervals. The two erasures 0x55 and 0xcc
produce identical [predictions](prediction.json) with SHA-256
`8623d304670f1b604a8992363cf242580875a477e0ccd19008b9cef63d1df603`.
[first-reveal.log](first-reveal.log) retains that comparison. [controls.py](controls.py)
uses a third fill and checks 100 forbidden endpoints, 58 damaged exterior
references, 57,904 compared code-bit flips, 573 incorrect field values,
1,268 metadata mutations and both shifted boundaries. The comparison
rejects removing either residual mask.

* The Base64 object supplies nine source suffix, line and column tuples.
  The executable's vendor prefix resolves each to one Location. The
  sysroot slice failure and the unique bounds panic literal distinguish
  the two GOT cells. The compiler's cargo-cache prefix differs.
* The Arc release calls both the hidden map destructor and the external
  clear method. The latter and two disjoint drops agree on the native
  handle release and sized free cells. One of three complete dying-next
  matches has no other decoded incoming use. The handle collector has
  unique 340- and 2,168-byte helper matches. One of 37 drift entries calls
  the right 136-byte cleanup family. Its distinct cleanup and the Vec
  builder's cleanup exclude two copies. The unused insertion helper
  between those builders supplies the small-input edge.
* The 335-byte sorter belongs to the property map. Its exterior caller
  also reaches a matching 2,300-byte bulk routine. The pivot and scratch
  signatures lead through the recursive sorter to the drift helper.
  A 1,094-byte Vec drop runs on success. The unwind call uses a distinct
  86-byte wrapper. The other wrapper is already called by the collector.
* All three path Debug callbacks share an exterior parent with a second
  formatting method loaded 17 bytes later. Each contiguous run of
  32-byte formatting tables contains one matching string formatter.
  Vec of PathBuf and Vec of String share the outer template, yet select
  different method tables. The two database error objects have 24-byte
  owner records and 21-byte drops. Two other string tables match their
  code and data neighborhoods. One retains adjacent Error and message
  literals. The other's Error follows an EOF string and message lies
  within the next 4 KiB. The earlier h2 Deque instantiation shares the
  machine shape despite different strings and a different method.
* The 5,661-byte database open binds both 64-byte descriptor collectors.
  Its guard destructor and three Vec copies separate the exterior user
  branches from the still-unused cleanup. Four flanking functions agree
  on the 32-byte allocation reserve. The CString fold matches uniquely.
  A different 643-byte collector uses another reserve and destructor.
* Two packed neighbors of the 69-byte OnceLock helper share a Location
  and a table run. One 18-byte shim there forwards to the adjacent
  callback as in all six exact peers. The reserve's own six peers all
  call the immediately preceding grow helper. The unreferenced 108-byte
  grow matches the earlier compiler template at this position.
* The unsigned writer's adjacent 901-byte encoder identifies a reserve
  and its grow call. A distinct 658-byte encoder and its three
  width-specific writers distinguish the grow-and-reserve implementations
  from three shorter alternatives. [variants.log](variants.log) records
  other compiler differences. These results depend on code and data
  locality, retained copies having live users of the searched forms,
  and specialization sharing across the observed families. Direct
  branches, RIP-relative calls and LEAs, and ELF RELATIVE entries do not
  exhaust computed references.

## Remaining ambiguity

The account reader at 0x3262b90 calls the 2,236-byte U256 decoder and
two sibling decoders. These supply the panic sites, EOF descriptor and
cleanup. Two complete exterior U256 decoders agree on all 243 relative
switch arms. Two narrower decoders identify the hexadecimal prefix and
error converter. The 32-byte Expected formatter and typed visitors
separate the byte, newtype and map calls.

At offsets **452 and 1762**, both 116-byte sequence visitors have the
same body outside their references, the same five destinations and
the same unwind instructions. They have no other decoded direct or
RIP-relative users or RELATIVE pointers under the holdout. Both
2,236-byte peers use the higher-addressed visitor first. The frozen
prediction transferred this ordering and failed at four bytes. Swapping
the two destinations after reveal reproduces the observed order, which
is retained solely as a comparison. [cohorts.py](cohorts.py) verifies
that both smaller width groups exhibit both orders. The proposal keeps
both four-byte PLT32 fields zero and masked. An independently recovered
symbol-to-section mapping for this compiler unit could distinguish them.

## Unwind and data scope

The independent search rows reproduce 120 bytes. The frame comparisons
span 968 bytes, with 180 bytes in padded exception sections, 168 logical
exception bytes and 24 call sites. Eleven fresh Rust frames and their
exception records are fully predicted. The 639-byte collector has six
feasible LSDA positions in a 60-byte interval. The correct address
0x30d41c was distinguished only during comparison. Its FDE bytes 17
through 20 remain conditional.

[frames.py](frames.py) checks three supplementary models with the same
holdouts. The MessagePack writer uses the previous compiler's zR
CFA opcodes with the shared CIE, reconstructed extent and frame padding.
For the handle collector the direct Rust control has a one-byte shorter
call at instruction offset 382. Its matching 91-instruction sequence
determines the exception offsets across the wider GOT call. The U256
model uses the common FDE program and exception bytes of two exterior
peers. These last two are structural checks with separate provenance.

[The registry audit](overlap.log) found 33 previously occupied metadata
intervals. Only the unsigned writer's 8-byte search entry at 0xc258cc
and 68-byte FDE at 0xe5e5d0 are proposed, in [unwind.bin](unwind.bin).
No data used to infer code bindings is claimed. This scoped result
leaves whole-link equivalence, historical Cargo settings, original
types and other Storage acceptance gates open.

## Reproduction

Run from the repository root with Python 3, pyelftools and Capstone.

~~~sh
p=research/work-items/RE-009-i3910-vendor41
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
python3 -B "$p/proposal.py" code
python3 -B "$p/proposal.py" data
python3 -B "$p/scan.py" a75b51a99d25661bbe74bc854e1bbaf11841283f
~~~

Omit the code or data selector for a combined proposal. Replay reads
the current inline registries and all shards and accepts the baseline or
its exact proposed replacements. The final historical scan needs the
local Git object. [offline.log](offline.log) records the static replay
and [original-uint.log](original-uint.log) the original writer checks.

On Linux x86-64 with Rust 1.95.0 and a populated offline Cargo cache,
add `--rebuild` to the replay. The [build](build.sh) intercepts the
linker's inputs after ThinLTO with one job and prefixed jemalloc
declarations. No native database or allocator is linked. The Rust probe
uses an external RocksDB handle destructor declaration and layout probes
for distinct generic types. [build.log](build.log) and
[relocated-build.log](relocated-build.log) record two clean builds on
Boat 09 at different source paths. Both exported identical compiler
sections. No captured executable or probe was run.
