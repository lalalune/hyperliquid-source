# RE-001 · Two L1Map replacements in the portfolio-margin caller

Foundation, issue #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and result

The [earlier rebuild](../RE-001-node115-foundation-l1map-exchange/README.md)
left the map owner unknown. Can we distinguish its two 289-byte windows
without assuming that identical compiler bytes imply identical callees?

Yes. The FDE at `0x55e3770..0x55e4ad0` contains four direct calls. All four
are associated with locations in `l1/src/exchange/simulate_portfolio_margin.rs`.
They distinguish a map at stack offset `0x2e0` from maps at `0x80` and
`0x248`. Each replacement reaches a different set of three direct helpers.
This establishes a use by that caller. The original types and names remain open.

## Caller observations

| Call | Destination | Map in RDI | Value in RDX | Location loaded for RCX |
|---|---|---|---|---|
| `0x55e38d5` | `0x4dbe6b0` | RSP + 0x2e0 | RBP | 66:33 |
| `0x55e3c28` | `0x4dbe6b0` | RSP + 0x2e0 | R15 | 66:33 |
| `0x55e4225` | `0x4dbe7e0` | RSP + 0x248 or 0x80 | RBP | 130:48 or 127:53 |
| `0x55e4857` | `0x4dbe7e0` | RSP + 0x80 or 0x248 | R13 | 110:49 or 113:30 |

The first two values are addends of operations guarded by JO. At the third
call, two JB edges reach the subtraction at `0x55e41fe`. Two JE edges skip it.
Another predecessor jumps from `0x55e4702` to `0x55e421f`, bypassing the
map and location setup at `0x55e4210`. At the last call, the path through
`0x55e480a` multiplies by 100 with unsigned MUL and checks overflow.
SUB and CMOVB select the map, the location and the magnitude of the difference.
RCX is overwritten inside the replacements. These caller-side references do
not establish that the original Rust source had a particular attribute.

Both replacement bodies take the key in RSI. The occupied tree path indexes
values at +0x60 in eight-byte steps. The ring path wraps at capacity and reads
the value at +8 in a 16-byte row. At +0xba the prior value goes to RDX before
the store and EAX becomes 1. The vacant path returns tag zero. Both bounds
failures load the 20 bytes at `0x9171a2` and call through `0x64df770`.
The relative relocation names `0x1680bd0`. The location records at
`0x649cc08` and `0x649cbf0` point to `base/src/l1_map/entry.rs` at 64:17 and
60:13 respectively.

## Distinguishing the helper paths

| Role | From 0x4dbe6b0 | From 0x4dbe7e0 | Differing child operand offsets |
|---|---|---|---|
| Entry | 0x4dcdbd0 | 0x4dc0cd0 | 202, 432 |
| Vacant tree insertion | 0x51f4880 | 0x51f10b0 | 73 |
| Ring insertion | 0x57eb220 | 0x57e9f40 | 47 |

The two 641-byte collection builders and two 2,518-byte tree insertion
helpers agree on all decoded destinations within each pair. The 397-byte
tree builders still differ. Their +201 edges lead to 2,072 and 1,632-byte
bodies. Their +344 slots resolve to 276 and 268-byte sort helpers. The
two ring growth paths also lead to different 100-byte functions.
[bindings.json](bindings.json) keeps each address, compiler archive, original
field list reference, raw difference offsets and decoded operands. The walk
ends at these children. Imported memcpy and memmove slots are resolved by
dynamic symbol, without assuming a runtime address.

Two further calls, `0x55e42dc` and `0x55e481e`, reach the 613-byte FDE at
`0x4ddd300`. Its direct calls support the inference of map removal. It
shares the scalar search at `0x57f47c0`, the collection builder at
`0x5b86cf0` and the iterator cleanup at `0x51db960` with the second entry
path. It checks tree length against 32, loads the compact value at +8 and
installs a zero ring head. The cleanup path reaches the `_Unwind_Resume` PLT
entry. The integrated removal build is 750 bytes. This FDE remains unmatched.

## What the builds establish

[probe.rs](probe.rs) instantiates the existing node115-base entry API with
a u64 key and two candidate value types. Signed checked addition motivates
i64 for the first use and the magnitude calculation motivates u64 for the
second. Equal code alone cannot prove signedness. Both Rust 1.95.0 builds
produce distinct replacement symbols and distinct child symbols.
[compiler.json](compiler.json) retains the two modes and both profiles.

| Comparison | Local bytes | Node bytes | Result per mode |
|---|---:|---:|---|
| Replacement, one codegen unit without LTO | 289 | 289 | 257 raw, 253 of 253 outside fields |
| Ordinary integrated insert in that build | 254 | 289 | Different extent |
| Direct children in that build | 4706 / 2717 / 290 | 995 / 263 / 271 | Three different extents |
| Replacement, ThinLTO with 16 units | 284 | 289 | Different extent |
| Entry and tree insertion with ThinLTO | 995 / 263 | 995 / 263 | Same unplaced code and fields as the helper archives |
| Ring insertion with ThinLTO | 270 | 271 | Different extent |

The non-LTO object bodies must agree with the earlier packet's unmodified
compiler bytes. The nine four-byte fields per function are PLT32, PC32 or
GOTPCREL with addend -4. No code operands are placed. The new probe reports
its own index sites in src/l1_map.rs and probe.rs. Only the earlier rebuild
reproduces the original source suffix and line coordinates. The common
24-byte zR CIE at `0xca6ed8` and the entire 56-byte FDEs at `0xf22668` and
`0xf226a0` agree after encoding the CIE distance and PC-relative start.
There is no LSDA for either replacement.

The 25 archived helper comparisons cover 17,136 bytes. Exactly one is raw
equal, the 289-byte scalar ring search. Of the total, 16,134 bytes agree raw
and all 16,072 bytes outside 266 four-byte fields agree. The profiles and
archives are separate experiments. No single build reproduces this complete
call graph. The prior shared source in the registry is unchanged. No new
byte credit, ownership transfer or gate change is requested.

## Reproduction

Run from the repository root on Linux x86-64. The script uses locked,
offline dependencies of node115-base and the existing exchange probe for
its vendored allocator. The first profile runs local Rust tests covering
a wrapped ring, replacement before promotion, insertion at the 64-row limit,
tree updates, value extremes and a corrupt occupied index. The second
profile only compiles local code. The captured ELF is always read as data.

```sh
p=research/work-items/RE-001-node115-l1map-replacements
d=$(mktemp -d work/replacements.XXXXXX)
for build in a b; do
    bash "$p/build.sh" "$d/$build"
    python3 -B "$p/verify.py" --build "$d/$build"
done
python3 -B "$p/verify.py"
python3 -B -m unittest -v tests.test_l1map_replacements_115
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

[Offline log](offline.log) includes the two fresh runs and regression controls.
The tests redirect calls to the other specialization, swap panic locations,
change the caller conditions and removal threshold, and corrupt the code and
unwind instructions. New source is MIT. Earlier compiler excerpts and
dependencies retain their original terms.

## Replaying a fresh build in another checkout

The two fresh builds in [checkout-replay.log](checkout-replay.log) failed
the original compiler comparison. Both reproduced the same body, relocation
records, helper bytes and unwind data. Only the last 16 lowercase hexadecimal
digits in 12 legacy Rust symbols differed. The exact absolute source roots
were `/tmp/re-115-a` and `/tmp/re-115-b`. Each used `work/local` as its
relative output directory. Run the build and verification commands above
from either root with that output path to repeat the check.

For each value mode the ordinary symbols are the replacement, its entry
call at +27 and ordinary insert. In ThinLTO they are the replacement,
entry and remove. The verifier checks the complete mangled stem in each
slot, including the section prefix. The 12 suffixes must all stay unchanged
or map one-to-one to 12 new hashes. The rest of both reports must agree
exactly. The standard library symbols distinguish the modes even when the
body bytes coincide. The hashes alone cannot establish a source type.

[checkout-roots.json](checkout-roots.json) preserves both full compiler
reports as lossless deltas from `compiler.json`. Replace each recorded
`17h<old>E` with `17h<new>E` in the original bytes and check the resulting
SHA-256. Only the tests use these example hashes. The archived target
comparison, original negative results and byte accounting are unchanged.
