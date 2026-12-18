# RE-012 #3921 · Which address rows enter the result vector?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Info API. Based on 3a334cdf85. Static linked VAs, exclusive ends.
No captured program or compiled probe executed.

## Observations

The direct call at 0x2f1092b in 0x2f10640 passes an iterator at
rsp+0xa0. The last two captured words are at rsp+0xe8 and +0xf0.
The complete 0x2ee5e70..0x2ee645e FDE reads a ring with stride 32
and payload at +20 or advances a tree at 0x2f07760. Its two loops
have parallel rejection paths.

| Check | First result | Subsequent results |
|---|---|---|
| Lookup through [0x2eeae10](../RE-012-info-builder-keys-115/README.md) at state +176 | +0xa1 | +0x430 |
| Null skips this address | +0xa9 | +0x438 |
| Call through 0x64e8b50, relative addend 0x2f0fee0 | +0xba | +0x454 |
| First word 0x8000000000000001 skips the converted row | +0xd5 | +0x46f |

Exhaustion before a successful conversion writes (0, 8, 0). The
first allocation is 352 bytes, enough for four rows. The reserve
call uses alignment 8 and element size 88. The conversion stores
a map-sized prefix, three floating point fields, a time word and
20 address bytes. The caller tests the resulting length against 2.

## Interpretation and limits

The [Rust model](rows.rs) filters a hybrid address map through a
borrowed owner index and an external conversion returning Option.
The 12-byte input and the context are opaque. The conversion is
declared without a body or stub. Its output prefix is modeled as
a u64-keyed map of triples, consistent with the 32-byte ring drop
and the converter's three adjacent doubles at +0x423 and +0x42c.
This does not identify the source types or the public response.

The collector gives **1459/1518 raw**, **1518/1518 placed**.
The only adjusted bytes are 18 four-byte ELF fields using S + A - P.
Among 12 same-size single-start FDEs only this one agrees outside
those fields. Shifting each destination independently or flipping
the first opcode fails. Adding one u64 to the result row grows
the collector to 1546 bytes. CFI bytes and decoded LSDA call sites
agree. Three more complete helper comparisons agree after placement
without additional credit, at 0x2f07760 (491/507 raw), 0x2ef3770
(130/142) and 0x2ef3680 (217/233).

[census.py](census.py) checks the B-tree source records and paths,
dynamic slots, runtime bindings and cleanup sites. Both temporary
drops call 0x2ee7f30, which reaches 0x2f0a890. The vector drop
0x2ee9260 reaches 0x2ee8820. These are existing dependency windows.
The new build emits different drop bodies and index lookup code.
Only their call edges are placed here. The helper implementations,
conversion internals, enclosing caller, linked unwind pointers and
whole-component identity remain outside this comparison.
No acceptance changes.

## Replay

Use fresh directories at repo root with the locked dependencies cached.
[build.sh](build.sh) uses the existing JSON variant harness for IndexMap
and the allocator, with the margin-rows ThinLTO driver. Rustc 1.95.0
uses opt-level 3, overflow checks, 16 rlib codegen units and five for
ThinLTO. Builds warn about the opaque context field and vendored cfgs.
[offline.log](offline.log) records the paired replays and [census.json](census.json)
includes the wide control and exact instruction checks.

```sh
set -eu
p=research/work-items/RE-012-info-address-filter-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i33Z work/i33ZA; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c filter.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i33Z/filter.sha256 work/i33ZA/filter.sha256
```
