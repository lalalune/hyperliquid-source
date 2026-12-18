# RE-005 #3912 · Shared result stores in the TWAP JSON wrapper

Action-wire, node #115 Linux x86-64. ELF virtual addresses. Static only.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline f37e672c4a, [in-place Rust probe](../RE-005-i3912-twap-convert/twap.rs)
and its [conversion model](../RE-005-i3912-twap-convert/decimal.rs).

## Evidence

The earlier in-place JSON probe produced 328 bytes for the 332-byte
FDE at 0x3c4b540..0x3c4b68c. Which stores does the target share?
Calls at 0x3a49be5 and 0x3a49d73 in the complete 3653-byte parent
at 0x3a49750 reach this wrapper. The initial decode failure writes
the error word and byte 2 at output +22, then jumps to the epilogue.
On the other path the decimal parser receives rsp+8, the original
string slot. The word at rsp+0x30 is compared with 418.

On equality the target loads the scaled size and stores the other
fields. Otherwise the call at 0x3c4b67f constructs an error. The
instruction at 0x3c4b684 sets bpl to 2 and the jump at 0x3c4b687
returns to 0x3c4b5da. There `48 89 03 40 88 6b 16` stores rax to
[rbx] and bpl to [rbx+22] for both paths. The Rust comparison supports
an error pointer or a u64 size in the first word and a bool niche
in the last byte.

## Implementation and comparison

[build.sh](build.sh) compiles the unchanged Rust input using the
locked RE-010 reader harness. The 328-byte build merges the final
byte across all three paths. Disabling SimplifyCFG common instruction
sinking gives 335 bytes with separate first-word stores. Adding the
LLVM merged load/store motion pass gives one pointer phi and the
existing byte phi. [offline.log](offline.log) includes the relevant
LLVM IR and the full negative comparison. This is a sufficient
compiler configuration. The original pass pipeline remains unknown.

One complete STT_FUNC compared to one complete target FDE. Zero raw
matches and one relocation-qualified match. 313/332 raw bytes and
312/312 fixed bytes agree. [comparison.json](comparison.json) records
all differences, hashes, the 16 matching decoded CFI rows and five
four-byte relocation fields with addend -4. Only those fields are masked.

| Offset | Type | Destination | Check |
| ---: | --- | --- | --- |
| 23 | PC32 | 0x7bc409 | TwapWireSerde |
| 30 | PC32 | 0x6476a60 | 12 pointers and lengths for a, asset, b, isBuy, s, sz, r, reduceOnly, m, minutes, randomize, t |
| 51 | PLT32 | 0x39d5fd0 | 5416 target, 6087 compiled here, [separate matched visitor](../RE-005-i3912-twap-fields/README.md) |
| 117 | GOTPCREL | 0x64e4d00 | RELATIVE to 0x3be4ba0 |
| 320 | PLT32 | 0x46f3570 | JSON custom error, 228 target, 258 compiled |

## Reproduce

From the root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 and readelf 2.42. Use fresh output directories. The
object build uses opt-level 3, 16 codegen units, overflow checks on,
LTO off, `-Cllvm-args=-simplifycfg-sink-common=false` and
`-Cpasses=mldst-motion`. No target or probe execution.

```sh
p=research/work-items/RE-005-i3912-twap-json-motion
for n in a b; do
  bash "$p/build.sh" "work/motionbuild10$n"
  python3 "$p/check.py" --objects "work/motionbuild10$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Two clean builds agree. ThinLTO with `-Cllvm-args=-sink-common-insts=true`
also gives 332 bytes, but 72 fixed bytes differ starting at +206.
It loads the unaligned block at rsp+0x38 before the aligned copies.
Swapping the last two aliases or flipping any of six sampled fixed
bytes including both boundaries fails. The conversion model establishes
the wrapper ABI only. Error meanings, formatter and converter bodies,
other data, vtables, exception tables and final linkage remain open.
No gate change. Next identify why the JSON custom error helper at
0x2e325b0 is 30 bytes shorter than the probe.
