# RE-001 #3929 · SmallMap JSON token dispatch

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 99aceaaa76. Can the [RE-002 reader objects](../RE-002-node115-elf-json-small-map/)
place the remaining token tables for the registered SmallMap deserializers?

## Reproduce

From the root on Linux x86-64 with Python 3.12, pyelftools, Capstone 5.0.7,
GNU binutils 2.42 and Rust 1.95.0. Use two fresh output paths. The prior
build script recreates its value and reference subdirectories. It uses
the existing Cargo.lock, release profile, v0 symbol mangling, saved
ThinLTO objects and a no-op linker. No target execution.

```sh
p=research/work-items/RE-001-node115-small-map-token-rodata
q=research/work-items/RE-002-node115-elf-json-small-map
export CARGO_BUILD_JOBS=3
for out in work/token-a work/token-b; do
    test ! -e "$out"
    bash "$q/build.sh" "$out"
    python3 -B "$p/tokens.py" "$out" >"$out/check.log"
    cmp "$p/offline.log" "$out/check.log"
done
python3 -B "$q/replay.py" work/token-a work/token-b >work/token-readers.log
cmp "$p/readers.log" work/token-readers.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Add `--register` to the tokens command to reproduce the foundation data
shard using the existing decoder switch registrar.

## Evidence

[Reader replay](readers.log) identifies 242 SmallMap deserializers.
Of their 242 tables, 128 already had data windows at the base. This
packet covers the other 114. The two invalid-peek support tables are
also outside the claim. [Records](records.json) list each complete
input section, model, consumer VA, length, LEA bytes and object symbol.
The first reference at 0x2d57fb2 in 0x2d57f10 addresses 0x610614.
The last at 0x2d9a1e2 in 0x2d9a140 addresses 0x6153f0. These are ELF
VAs. Subtract 0x1000 for text file offsets. Data VAs here equal file
offsets. Each range ends 132 bytes past its start. Interleaved tables
in the span ending at 0x615474 receive no additional credit.

In each reader the bytes at +148 begin `448d47a54183f8200f87`.
Subtracting 91 and comparing unsigned against 32 selects the 33
indices from ASCII 91 through 123. The LEA at +162 supplies the sole
table base. At +169 the signed dword load, add and indirect jump use
that base. In model 93 the offsets from the consumer for `[`, `f`,
`n`, `t`, `{` are 179, 1167, 1319, 1047, 503. All other in-range
indices reach +446. The same partition holds across all 29 models.
This identifies a JSON token decision. It does not identify the
original application types.

## Implementation and comparison

Use the reference profile with drop_by_reference. Require complete
registered FDEs, the prior unique model and the compiler body. For
59 previously placed consumers undo only validated code operands to
recover the compiler bytes. The other 55 match unplaced inputs.
The shared switch comparator checks every non-relocation code byte,
the RIP reference and a zero-filled allocated input with exactly 33
local PC32 relocations. For each cell compute S + A − P using the
consumer section VA, symbol offset, compiler addend and cell VA.
No target table byte supplies the linked result. Check signed branch
destinations against local instruction starts and the prior offsets.
Repeat the xref and instruction checks with objdump.

## Results and limits

[Linked image](linked.bin) in increasing table VA order and
[offline log](offline.log) agree in two builds. All 15,048 bytes
match without masks. All 114 images differ. For 293 pairs sharing a
model, every cell differs by the change in consumer VA minus the
change in table VA. Both four-byte shifts and low-bit flips at bytes
0, 66 and 131 fail for every section. This does not establish a full
link, the remaining constants of these readers, helper bodies,
vtables or unwind identity. No code or gate change. Next locate
uncompared literals reached by the same reader models.
