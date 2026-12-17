# RE-012 #3921 · How tokenConciseAnnotations projects and collects rows

Info API query arm 47. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `21d8f475121c0112db234857c34d73cedbb31ecd`. All addresses are ELF
virtual addresses. Bounds below come from individual .eh_frame FDEs.
Static only. No captured code or comparison archive executed.

## Evidence

The [reader](../RE-012-info-token-annotations-115/README.md) calls
0x2381930 at 0x2cfa4e3. The collector calls 0x294cb00 first at
0x2381950, then at 0x2381ad2 on a local cursor. The
[assets iterator](../RE-004-i3908-b17-balance-row-and-token-extras/README.md)
skips nonzero classifications before checking the token number against
the count at +0x28. An out-of-range number takes the unwrap failure.
On an annotated row the indirect call at 0x294cbd9 uses GOT slot
0x64e4dd8, RELATIVE addend 0x2f05140. Its input points 0x80 bytes
into the token of stride 0x158.

**The 72-byte output uses at least 96 bytes of source layout.** At
0x2f05154 the helper loads the length at +0x10. It tests the niche
at +0x48 and, if present, reads a second length at +0x58.
At 0x2f051ea it adds 0x30 to the source address before calling
0x2eea710. This clones a vector of 24-byte entries, allocating and
copying each nonempty byte buffer. The stores at 0x2f051fb..0x2f05225
put the first buffer at +0, the optional one at +0x30 and the vector
at +0x18. The source interval +0x18..+0x30 is skipped. Its contents
and the complete source type remain unknown.

With an empty first result the collector writes capacity zero, pointer
8, length zero. Otherwise it allocates 320 bytes for four 80-byte rows.
At 0x2381b25 equal count and capacity lead to a reserve of one additional
row with alignment 8 and size 80. On failure while reserving, landing
pad 0x2381ba9 drops the pending payload and then the accumulated vector.
Failure in the second iterator call goes to 0x2381bc4 and drops only
the accumulated vector. The first allocation error uses 0x2381b96
to drop just the pending payload.

## Rust comparison

[rows.rs](rows.rs) models buffers as String and the projection as a
three-field tuple struct. The observed copies and destruction order
support those layouts. UTF-8, source field names, the meaning of the
16-byte index key and the original Rust declarations are unproven.
The classifier is external. The token newtype, non-unwinding out-of-line
destructor and loop rotation threshold are probe choices. The original
compiler configuration is unknown. An earlier one-unit probe with a
filter map produced 810 bytes for the collector. With local-only LTO
the projection retained external String clone calls and took 267 bytes.
A ThinLTO static library imports their implementations. Wrapping the
return in ManuallyDrop inside the projection gave the right length but
moved the vector stores ahead of both buffer stores. Returning Contents
directly reproduced the order.

| ELF start | Function | Raw equal | RELA fields | Placed equal |
|---|---|---:|---:|---:|
| 0x2381930 | collect, ends 0x2381bd7 | 633 | 12 | 679/679 |
| 0x2f05140 | project, ends 0x2f05293 | 299 | 10 | 339/339 |
| 0x2eea710 | clone vector | 334 | 8 | 366/366 |
| 0x2ee7fd0 | drop strings | 116 | 2 | 124/124 |
| 0x22fe6d0 | drop rows | 92 | 2 | 99/99 |
| 0x231e050 | reserve | 130 | 3 | 142/142 |
| 0x231dc90 | grow | 217 | 4 | 233/233 |

Of ten selected bodies, zero are wholly raw-equal, seven match after
41 placements (1,821 raw-equal bytes of 1,982), and three have unequal
extents. The [record](comparison.json) preserves the streams, real
relocations, dynamic slots, imports, FDEs, unwind differences and
negative results. The [replay](compare.py) checks symbol fragments,
PLT32 or GOTPCREL type, addend −4 and zero placeholders. It applies
S + A − P using target-informed call addresses or GOT slots. No masks.
Every single destination shifted by one and each altered first opcode
break equality. Decoded branch controls cover empty and out-of-bounds
indexes, capacity and growth, the end sentinel and the 24-byte vector
allocation limit. These are static checks of branch operands and
directions, without runtime fixtures.

CFI agrees apart from four trailing DW_CFA_nop bytes in the projection
and vector clone objects. Six call-site tables agree including absent
tables. In the projection the cleanup region starts at +174 in the
object and +170 in the target. Only the four-byte add r12, 48 differs
in coverage. All call sites have the same landing actions. CIE,
personality, final layout and whole-program unwind identity remain open.

As a separate control, two fresh builds of the existing assets harness
reproduce its registered iterator body at 0x294cb00. The 331/351 raw
comparison becomes 351/351 with five placements. The class and copy
calls use GOT slots. The tree step binds directly to 0x2391040. A
PC32 field references the target panic Location at 0x64768d8, and the
last GOT call binds unwrap failure. The Location points to
l1/src/spot_meta.rs line 119 column 33. The object Location differs
and both records are preserved. The assets harness models a 72-byte
opaque Extra with a copy boundary. This suffices to reproduce the
caller's instructions. It cannot describe the 96-byte input prefix
accessed inside that boundary. This control is excluded from the table.

The new build emits 362 vs 351 bytes for the iterator, 173 vs 157 for
payload destruction and 520 vs 552 for B-tree next. Their incoming
edges are placed conditionally. The last five table rows already have
dependency registrations. The collector specializes alloc and the
projection has a registry-state caller with no verified info-api source
location of its own. No new ownership, twin credit or gate change.
Next isolate the projection behind a separate crate boundary for the
indirect call at 0x294cbd9 and compare the iterator again.

## Replay from repository root

Use the cached locked allocator dependency of query cleanup. The
[offline log](offline.log) includes tool versions, input hashes and
the two builds. Both produced identical rows object files.

```sh
set -e
p=research/work-items/RE-012-info-annotation-collector-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/rows.rs"
a=research/work-items/RE-004-i3908-b17-balance-row-and-token-extras
for d in work/i16a work/i16b;do
 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked -j4 --manifest-path "$a/harness/Cargo.toml" --target-dir "$d/assets"
 cargo +1.95.0 build --manifest-path research/work-items/RE-012-info-query-cleanup-115/Cargo.toml --release --offline --locked -j5 --target-dir "$d"
 deps=$d/release/deps
 out=$d/rows
 mkdir -p "$out"
 rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C relocation-model=pie -C codegen-units=16 -C lto=thin -C llvm-args=-rotation-max-header-size=6 --out-dir "$out" --crate-type=staticlib --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) -L dependency="$deps" "$p/rows.rs"
 (cd "$out" && ar x librows.a $(ar t librows.a |grep '^rows.rows\.') && sha256sum rows.*.o)
 python3 -B "$p/compare.py" "$d"
done
```
