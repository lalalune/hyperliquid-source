# RE-004 #3908 — five-field asset MessagePack writers

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Research base 9882750696. Can the two gaps between the registered
[PerpAssetMeta writers](../RE-001-node115-first-party-serialize-wave4-census/)
be explained by a single Rust row and two serializer specializations?

## Evidence

Original ELF virtual addresses, end exclusive. Both complete STT_FUNC
sections have the lengths of the corresponding .eh_frame entries. Each
matches just one same-length FDE under its own relocation mask.

| Target | FDE | Raw equal | PLT32 | PC32 | Direct callers' call sites |
| --- | --- | ---: | ---: | ---: | --- |
| [0x28dd3d0,0x28dd757) | 0xd67e38 | 823/903 | 14 | 6 | 0x227a62a, 0x227f7a6, 0x227f7c5, 0x22802f5 |
| [0x28dd760,0x28dd993) | 0xd67e84 | 480/563 | 12 | 9 | 0x227a3da, 0x22802d6 |

The E8/E9 scan covers .text and checks instruction boundaries from the
enclosing FDE starts. At entry rdi points to the result, rsi to the row
and rdx to the serializer. The first writer selects 0x85 or 0x95 at
0x28dd3e7..0x28dd3fb from byte +27. The second branches on byte +11
and passes 5 to 0x25e7670 or 0x25e7940. Named mode emits these keys
in order. In compact mode the values retain that order.

| Key | Input | Observed anchor |
| --- | --- | --- |
| coin | pointer +8 and length +16 | 0x28dd442 immediate, 0x459ec0 literal |
| szDecimals | unsigned byte +53 | 0x28dd4ad and 0x28dd4bb immediates, 0x5ff1ba literal |
| oraclePx | pointer +32 and length +40 | 0x28dd516 immediate, 0x459be8 literal |
| marginTableId | address +48 | 0x5ff1c4, newtype name MarginTableId at 0x616a3f |
| marginMode | byte +52 | 0x5ff1dd, tags 0, 1, other select normal, noCross, strictIsolated |

0x226f217 and 0x226d057 read a dword through the newtype argument and
call the respective unsigned writer. The Rust input models the three
canonical mode variants. Names, native ownership, admissible ID range,
private writer types and the economic interpretation are inferred.

## Implementation and comparison

Independent MIT Rust in `harness/src/main.rs`. The standalone harness
uses the vendored dependency pins of RE-006-node115-orderbook-fde-wave4,
with serde 1.0.229, rmp 0.8.14 and rmp-serde 1.3.0. This tests a build
hypothesis. A derived row with plain String and a derived newtype gave
858 and 550 bytes. Outlining newtype serialization, retaining the generic
reserve argument layout and making the string borrows non-frozen with a
zero-sized Cell keep the two string reads after their key writes. The
Cell is a code generation choice. The target does not establish its use.
No unsafe code or target byte input enters the Rust build.

`bodies.bin` concatenates the two compiler sections, in table order.
`census.json` retains every differing offset, object relocation, source
symbol, target destination, helper size pair, caller and frame. Only
four-byte RELA fields with addend -4 are masked. All other bytes agree.
Assigning the listed addresses by symbol role and checking each PC32
literal against .rodata reproduces the target bodies via S - 4 - P.
There are no vtable operands or LSDAs. The CIE at 0xca6ed8 and FDE bytes
outside the CIE and start references agree with the object.

## Reproduce

Linux x86-64, Python 3, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0
(LLVM 22.1.2). From the checkout root, only the independent tests run.

```sh
mkdir -p work
p=research/work-items/RE-004-node115-perp-asset-rmp
python3 -B "$p/census.py" >work/perp-rmp.log
cmp work/perp-rmp.log "$p/offline.log"
cargo +1.95.0 test -j4 --offline --locked --manifest-path "$p/harness/Cargo.toml" --target-dir work/i4-wire-check-dir
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x28dd3d0 --stop-address=0x28dd993 artifacts/node/115/hl-node
make verify catalogue-check
```

The checker builds twice in fresh directories with ThinLTO, opt-level
3, overflow checks and RUSTFLAGS="-C save-temps -Awarnings". See the
exact Cargo arguments in census.json. Regeneration uses census.py
--generate, then register.py and make catalogue. Both builds must agree.
Each opcode flip and truncation fails. Redirecting a masked call or
literal survives masking alone and fails the destination check. The Rust
test checks 30 successful messages across both headers, all three modes,
text lengths 0/31/32/255/256 and integer boundaries up to u32::MAX.
These wire checks support the source model only.

## Results and limitations

1,303/1,466 raw bytes agree, zero non-relocation differences. Both
writers are distinct compiled bodies. This does not close their helpers.
The inline writer's string helper has the same size, 650 bytes, without
a helper identity claim. The other eight helper size pairs differ
(offline.log). In particular, the indirect candidate uses a borrowed
buffered writer while 0x25e8750 grows a vector through 0x231dc90 and
0x231e050. A matching caller does not identify the sink. Errors,
allocation, linked unwind placement, indirect users and complete
component coverage remain open. No gate requested. Next isolate the
fallible growth path at 0x25e8aa2 and its effect on writer specialization.
