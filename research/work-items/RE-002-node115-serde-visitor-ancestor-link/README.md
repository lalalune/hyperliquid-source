# RE-002 · Serde visit_u8 through a common decoder ancestor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can a different branch from the same dispatcher identify the last
unplaced expected-value table in previously partial `visit_u8` calls?
The [earlier comparison](../RE-002-node115-serde-visitor-segments/)
fixed the four shared references. Of its 2,887 incomplete methods,
1,130 are `visit_u8`. The [comparison](linked-comparison.json) records
391 table predictions, with one per eligible method.

| Result | Methods | Bytes |
| --- | ---: | ---: |
| Complete with two steps to visit_u8 | 65 | 8,278 |
| Complete with three steps to visit_u8 | 46 | 5,807 |
| All complete | 111 | 14,085 |
| Rejected | 280 | 33,599 |

The [exact archive](linked-code.bin) contains 54 default-census and
57 layout-census functions. The gain over the four shared bindings is
416 equal bytes. Shifting one destination by eight failed all 555
controls. [Rejected placements](rejected.bin) retain 531 differing
positions. Those 280 methods and the other 739 with no proposal keep
their previous registry entries.

## Inputs and decisions

1. Recheck the three locked Rust 1.95.0 builds from the
   [source comparison](../RE-002-node115-serde-visitor-link/). Use the
   original five relocation fields and section bodies. Withhold every
   one of the 1,130 full target FDEs before searching for references.
   Trace dependencies through the prior comparison records and exclude
   1,279 further visitor methods that depend on any withheld method.
2. From a common caller, follow two or three calls or jumps to a
   `visit_u8` section and two along a different branch to a
   `visit_bytes` section. Intermediate functions must be outside the
   visitor census. Require decoding from each FDE start. The search
   admits aligned GOT slots with relocations. All 1,732 selected edges
   in this comparison were direct, checked separately in 777 caller FDEs.
3. Test the hypothesis that the byte-slice method precedes the u8
   method within two MiB. Require a one-byte length difference and
   identical compiler bytes after the final relocation. Prefer a shorter
   route to u8, then a closer preceding section, then closer dispatch
   sites. The method extends the [earlier branch comparison](../RE-002-node115-serde-visitor-branch-link/)
   beyond one MiB and includes a deeper path. Exploratory comparisons
   on this image tested distance, path length, call frequency and
   dispatch ordering. The number of rejections makes this rule unreliable
   as a general predictor.
4. Authenticate the witness's compiled bytes, table, formatter and
   error constructor. Require all four shared bindings to agree with
   the preceding comparison. Freeze all proposals before comparing
   full sections with the original ELF. Retain the candidate on failure
   without trying a second table. Each edge is recorded as
   `[caller start, instruction address, GOT slot or zero, destination]`.

For example, the dispatcher at `0x1a4cce0` calls `0x1835d70`, which
reaches `0x264cf10` via `0x233d5b0`. The other branch reaches
`0x2639f40` via `0x1aeab20`. The latter visit_bytes method identifies
the expected-value table at `0x6435950`. The complete reconstructed
visit_u8 section matches using that table.

These observations establish static references and within-image
section placements. Dynamic reachability, original application types,
the full dependency graph and whole-library equivalence remain open.
The source probes retain the parent packets' licenses.

## Replay

Python 3.14, Capstone 5.0.7, GNU objdump and Rust 1.95.0 on Linux
x86-64 with the parent harnesses' offline dependencies. The
[offline results](offline.log) include the retained-section replay,
cached build and a fresh build. No captured program or probe ran.

```sh
p=research/work-items/RE-002-node115-serde-visitor-ancestor-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/rebuild.py"
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir work/visitor-ancestor
```
