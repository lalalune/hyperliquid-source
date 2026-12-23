# RE-010 #3919 · JSON readers for Locus.ctr and ctr.ac

Exchange, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. Base 435cc5d468. No gate change.

## Evidence

| Record | Range | FDE | Direct caller site | Sequence sites | Raw | Fixed |
|---|---|---|---|---|---:|---:|
| AbstractionCounters | 0x1eb5990..0x1eb6b58 | 0x10c3a5c | 0x1f77fd4 | 0x1f7885e → 0x1d70226 | 4259/4552 | 4256 |
| ExchangeCounters | 0x1f77820..0x1f78e58 | 0x10c7398 | 0x1f7f034 | 0x1f8184f → 0x1d6f0fb | 5384/5688 | 5380 |
| AbstractionCounters | 0x4052350..0x4053538 | 0x1287958 | 0x40c9a84 | 0x40ca31c → 0x3ef0156 | 4290/4584 | 4284 |
| ExchangeCounters | 0x40c92d0..0x40ca941 | 0x1289804 | 0x4113831 | 0x411605f → 0x3eed03b | 5436/5745 | 5433 |

The [Locus callers](../RE-015-chain-codec-115/locus-map-required/README.md)
at 0x1f7e100 and 0x4112920 call the outer reader directly on map input
and via the 141-byte SeqAccess wrappers on array input. Each outer
reader calls the inner one at +0x7b4. The other path uses a 133-byte
wrapper. The four Expected vtables name the two records through methods
0x2420450, 0x2c7d490, 0x3c4d870 and 0x3c4d2d0 in table order.

The derived Rust model infers seven u64 fields tn, vn, tc, sc, to, so,
ad and a nested ac before ad. The inner keys are p, m, l, L, M, b, c,
s and t. The first four are modeled as u64, then three LiquidationCounters
and two BucketCounter records. Both inner readers have five direct calls
to the former decoder (0x1e51aa0 or 0x3fe1dc0) and two to the latter
(0x1ea6cb0 or 0x4075fc0). The 41-entry inner switches at 0x5d0b1c
and 0x7c03c0 and nine-entry outer switches at 0x5d1bd0 and 0x7c10ac
agree with all compiler labels. These field types and names are an
interpretation of the dispatch, duplicate-key data and compiled code.

## Implementation and comparison

The MIT [order probe](../RE-008-fam-a-order-decoders/state/) comes
from tree d3057711004887a942fc14e797a7dcb95006a873. Its lockfile SHA-256
is `3042d4417635a234a2fbc0a730f554f283e9509b5bb149a7067e04c1d41dfe02`.
[probe.patch](probe.patch) applies the associated-constant default from
the [MessagePack experiment](../RE-010-alt-exchange-counters-epoch-const/README.md)
to the JSON probe. Both outer readers reference the same 12-byte
epoch value at 0x5d1ef0 and 0x7c1a58. This is consistent with chrono's
packed date and time. The source type and crate revision remain uncertain.

[control.log](control.log) preserves the unmodified builds. The inner
readers differ in 450 and 453 fixed bytes at the right lengths. The outer
readers span 5174 and 5222 bytes. With the constant default all four STT_FUNC bodies
are distinct and each matches exactly one same-sized FDE after masking
four bytes at each of 304 PC32, PLT32 or GOTPCREL fields (addend -4).
Zero raw matches, four qualified, 19369/20569 raw bytes, 19353/19353
fixed. Only these four readers are registered.

[bodies.bin](bodies.bin) stores unlinked object bytes in table order.
[census.json](census.json) records fields, destination maps, data checks,
helper comparisons and unwind programs. [check.py](check.py) uses the
Capstone call decoder and helper comparator in [compare.py](compare.py). It checks
direct calls, indirect slots, consistent symbol destinations, jump
tables, literals, panic coordinates and Expected methods. Replaying
operands read from #115 checks consistency only. Omitting any one
relocation fails the masked comparison. A displaced start, changing a
destination by one and a bit flip in each placed byte fail placement.
CIE, CFA and LSDA agree under tools/unwind_compare_115.py including
77-byte inner and 85-byte outer exception tables.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Cargo 1.95.0, Python 3.12, pyelftools 0.33, Capstone 5.0.7, GNU binutils
2.42 and patch. Use fresh prefixes. The release build uses ThinLTO,
checked overflow, v0 symbols, saved objects and a no-op linker. The
second feature retains extra io::Error drop users. This is a compilation
context hypothesis. No target or probe binary runs.

```sh
p=research/work-items/RE-010-i3919-exchange-counter-json
mkdir -p work/counters
bash "$p/build.sh" work/counters/base control
python3 -B "$p/control.py" work/counters/base >work/counters/negative
cmp "$p/control.log" work/counters/negative
bash "$p/build.sh" work/counters/a
bash "$p/build.sh" work/counters/b
python3 -B "$p/check.py" work/counters/{a,b}-{first,second} >work/counters/result
cmp "$p/offline.log" work/counters/result
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

The first capture used one Cargo job for a and two for b. Initial
generation adds `--write` to check.py, then `--register` to the census
command and runs `make catalogue`.

## Results and limitations

Each pair has 24 of 28 referenced definitions matching outside relocation
fields, including the inner reader. LiquidationCounters has equal length
but different code. peek_error spans 207 vs 102 bytes and parse_str 1069
vs 619. The allocator has no local definition. The unwinder PLT stub,
error text beyond the checked prefix, panic path prefixes and transitive
references remain open. No helper or parent credit. The Locus parents
compile to 18565 and 18613 bytes against 17793 and 17726 in #115. Next
isolate the parent sequence path around 0x1f8184f and 0x411605f. Full
component coverage, linked placement and runtime equivalence remain open.
