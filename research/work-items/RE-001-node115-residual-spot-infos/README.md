# RE-001 #3929 · SpotMeta spot_infos elements

ABCI, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1d7bf13cce. Which first-party record is written by the two
unassigned S3 callees of these sequence writers?

## Evidence

ELF virtual addresses with exclusive ends, text file offsets VA − 0x1000.
The existing ABCI SpotMeta writer at 0x2926290 loads ten bytes at 0x5fe992
(`spot_infos`) at 0x2926311. The other parent, 0x3c13960, loads the same
key at 0x7b9895 at 0x3c13c0e. The sequence calls and their element calls
are checked against instructions in each parent FDE.

| Sequence call → entry | Element call → FDE | Raw equal | Outside RELA |
|---|---|---:|---:|
| 0x292633a → 0x220a3f0 | 0x220a61b → 0x2925930–0x2925b34 | 480/516 | 480/480 |
| 0x3c13c3b → 0x4158dc0 | 0x4158feb → 0x3c438d0–0x3c43ad4 | 487/516 | 480/480 |

Mode at +27 selects 0x82 or 0x92. Immediate stores in named mode spell
`tokens` and `deploy_time`. The first value passes the base pointer and
`SideMap` (seven bytes) to 0x226ef20 or 0x41a1a90. The second advances
16 bytes and passes `Time` (four bytes) to 0x226cf70 or 0x419a5c0.
Allocation follows the registered SpotMeta parent. The exact defining
module, token type and Rust type names are inferred.

## Implementation and comparison

[spot.rs](spot.rs) derives Serialize with a two-word SideMap layout model
and a chrono NaiveDateTime wrapper. A dynamic-name root and an outlined
generic newtype call model the two call boundaries. Both clean builds
produce the same [single object symbol](bodies.bin) for two distinct
placements. [comparison.json](comparison.json) records raw differences,
operand destinations, callers, helper hashes, masks and FDEs. Two
relocation-qualified results, no raw-equal bodies. Raw bytes 967/1032,
outside RELA 960/960. Per placement only two PC32 literal operands and
seven PLT32 calls are masked, each four bytes with addend −4. Literal
contents and all 18 destinations are checked. One-byte truncations, shifted
starts, swapped destination lists and individual low-bit flips in every byte
must fail. CFI is compared after the 12-byte FDE prefix. No LSDA. Replay
tolerates symbol hash suffixes and source CIE distance.

The 142-byte growth helper agrees outside relocations. The SideMap
adapter is 5 vs 370 bytes, Time 189 vs 172. No helper credit. Payload
semantics, error paths inside adapters, vtables, downstream references,
complete unwind, original profile and whole ELF remain open. No gate
change or runtime claim. Next isolate the two element calls inside
0x226ef20 and compare the token encoding.

## Replay

Linux x86-64 repository root, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, Rust/Cargo 1.95.0 (59807616e, LLVM 22.1.2).
Stock offline RE-006 orderbook-twap-writers lock, ThinLTO, opt-level 3,
16 codegen units, checked overflow.

```sh
p=research/work-items/RE-001-node115-residual-spot-infos
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i15e work/i15f; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "$d"
done
# Registration after review
python3 "$p/check.py" work/i15e --register
make catalogue
make verify catalogue-check
```
