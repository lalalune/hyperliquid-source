# RE-012 #3921 · L4 direct-buffer Boolean fields

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 080e59dcd7. Static ELF VAs with exclusive ends.
One rmp-serde 1.3.0 dependency specialization. No gate change.

## Evidence

The [timestamp build](../RE-012-info-l4-timestamp-115/) gave a 152-byte
Boolean field. Changing only the RMP user's codegen unit count from five
to three produces 130 bytes. [census.py](census.py) finds one complete
match among 585 single-start FDEs of that length. The STT_FUNC occupies
the entire compiler section. For each call in 0x25ddf30 it compares
the 26 argument bytes and five call bytes after placing the two RELAs.
The three source calls name one field function, and all three key objects
agree with the node. The rest of the order encoder differs in length,
1,293 versus 1,401 bytes, and receives no credit.

| Call VA | Compiled offset | Order byte | Key |
|---|---:|---:|---|
| 0x25de1eb | +0x248 | 145 | isTrigger |
| 0x25de257 | +0x2b4 | 146 | isPositionTpsl |
| 0x25de280 | +0x2dd | 147 | reduceOnly |

At 0x260fb40..0x260fbc2 a zero byte at writer +27 skips write_str.
At capacity the writer reserves one byte, reloads length and resumes at
0x260fb6d. OR with 0xc2 selects the MessagePack marker for a Boolean
input of zero or one. The result of Marker::to_u8 is stored at the old
length, which is then incremented. The result tag is 0x8000000000000004.
No indirect call or vtable reference observed in this field.

## Comparison and limits

[census.json](census.json) retains unlinked, placed and original bytes.
118/130 raw, 130/130 after placing PLT32 fields +32, +54, +120. All
118 other single-byte flips and all three destination shifts fail.
The 60-byte FDE at 0xd2ef34 and 24-byte CIE at 0xca6ed8 match after
frame placement. No LSDA. Helper comparisons include their unwind records.

- Marker::to_u8 at 0x25eab50 agrees on all 78 raw bytes. Reserve at
  0x231e050 agrees on 130/142 raw and all bytes after three placements.
- The three-unit write_str is only 463 bytes. The five-unit build gives
  614/650 raw at 0x25e8bf0 and equality after placing the memcpy slot
  0x64df508 and eight reserve calls. This is a separate build.
- No helper credit. The checks use only real PC-relative RELAs with
  destination minus four minus operand VA. Cross-build linking, allocator
  and memcpy implementations, actual crate partitioning and whole-component
  identity remain open. Next resolve the children field at 0x260fa80,
  193 bytes from three units versus 192 in the capture.

## Reproduce

From repository root with fresh directories and the timestamp packet's
locked dependencies available offline. Skip the first loop if the two
timestamp builds already exist. All paths under work are transient.
[offline.log](offline.log) records both runs and hashes. No code from
the capture or the built probes runs.

```bash
set -eu
p=research/work-items/RE-012-info-l4-flags-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
for x in A B; do bash research/work-items/RE-012-info-l4-timestamp-115/build.sh "work/i156/$x"; done
for x in A B; do bash "$p/build.sh" "work/i156/$x"; done
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import platform,capstone,elftools;print(platform.system(), platform.machine(), platform.python_version(), capstone.__version__, elftools.__version__)'
sha256sum artifacts/node/115/hl-node
for x in A B; do
 d=work/i156/$x
 python3 -B "$p/census.py" "$d"
 (cd "$d" && sha256sum flags/*.o)
done
for f in work/i156/A/flags/*.o; do
 cmp "$f" "work/i156/B/${f#work/i156/A/}"
done
echo "All three RMP objects agree."
```

Registration uses `python3 -B "$p/census.py" work/i156/A --register`
and `make catalogue`.
