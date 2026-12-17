# RE-001 #3906 · Perpetual book level readers

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 8a7eaf99e6. Static ELF VAs. Can PerpMarket instantiations
be distinguished from the spot maps with matching instruction shapes?

## Evidence

[The owner table](../RE-001-node115-foundation-owner-evidence/functions.tsv)
identifies all three as foundation map readers. The chains in
[offline.log](offline.log) alternate enclosing FDE starts and E8 sites.
The first readers load the PerpDex derive text at 0x19fdf9c and 0x1ee7f56.
The nested readers load `levels` at 0x19fa975 and 0x1e54284. The dispatch
FDEs are 0x1bd1310 (MessagePack) and 0x2d73e10 (JSON).

| Input | Call site | Half-open FDE | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| JSON array | 0x2d73f01 | 0x27cf300..0x27cf601 | 703/769 | 701/701 |
| MessagePack array | 0x1bd14f3 | 0x27dd7b0..0x27ddbd1 | 982/1057 | 981/981 |
| Copied byte sequence | 0x1bd1808 | 0x27f4d20..0x27f5143 | 976/1059 | 975/975 |

The builder compares consecutive keys at stride 136 at 0x2da8aec.
Every visitor references `duplicate key` at 0x5f7454. The byte iterator
also refers to the count overflow Location at 0x642e2b8 in serde_core
de/value.rs, line 1096 column 17. The [signed-key probe](../RE-001-node115-spot-levels-27ccc70/)
checks the numeric visitor at 0x33ed210 and the two market paths.
The perpetual type assignment is inferred from this chain and the
independently compiled element readers. The shared drop code alone
cannot identify a market.

## Implementation and comparison

[The Rust probe](src/lib.rs) instantiates the wave5 SmallMap with
NonZeroI64 and RE-008 Level<PerpMarket>. Two clean builds give 2661/2885
raw bytes, 2657/2657 outside 57 four-byte PC32, PLT32 or GOTPCREL fields
with addend -4. No complete raw matches. [census.json](census.json)
records destinations, CFI and 224 matching LSDA bytes. The shared
[comparison](../RE-001-node115-spot-levels-27ccc70/levels.py) rejects
opcode mutations and redirected memcpy calls.

The opposite-market controls at 0x2816e50, 0x27d30e0 and 0x28199c0
pass masking. Each changes exactly the element reader, grow slot,
builder and vector cleanup. Slot 0x64e6720 and the spot slot 0x64e6978
both resolve to 0x43bcc20. The JSON and MessagePack array source hashes
repeat the spot shapes. The separate PerpMarket build names its own
specializations at the relocation sites. Only the copied-byte shape
is additional across these two packets. No registration for the
out-of-lane 0x28199c0 or helpers.

## Reproduce

From the repository root on Linux x86-64, using rustc 1.95.0 with the
locked offline dependencies and release profile in Cargo.toml. The shared
script records versions and checks two clean builds without executing
the target or probe.

```sh
p=research/work-items/RE-001-node115-perp-levels-27dd7b0
bash research/work-items/RE-001-node115-spot-levels-27ccc70/check.sh perp >work/perp-levels.log
cmp work/perp-levels.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Builder and cleanup

The first build without the function pointer root produced a 533-byte
builder with 148 differences outside fields. Keeping the pointer to the
PerpMarket builder reproduces 0x2da8aa0..0x2da8cb5 at 479/533 raw and
477/477 outside the 14 fields in the log. CFI and LSDA match. The body
hash repeats the spot builder shape. Distinct destinations include
collector 0x23b8000, sort slot 0x64e8490 and cleanup 0x2de3990 and
0x2de8430. The stride, 64-entry limit and 21-entry sort mutations fail.
Insertion sort, deque shrink and the 198-byte vector cleanup match.
The priority iterator at 0x2447830 called from both row drop paths
matches 906/938 raw and all bytes outside fields.

## Remaining gaps

All three element readers, vector cleanup 0x277a0b0, row drop 0x2778250
and grow match outside fields. Loop cleanup 0x22ffc20 differs at 111
non-field bytes as detailed in the spot packet. The collector is
413 bytes versus 780 compiled, the sort is 305 versus 266 and the
deque cleanup 100 versus 217. Next isolate the collector inlining
decision. Full layout, helper and relocation closure, CIE/personality,
vtables, runtime behavior and identity remain open. No gate change.
