# RE-008 #3926 — the writer paired with 0x5a719f0

Component `consensus`, Linux x86-64 node #115 at `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `dce6a79d39c7fea7c437df44c23e268ec8213fce`. ELF VAs.
This follows the 155-byte negative result in RE-008-i3926-heartbeat-maps-5a71730.
It covers the entire 271-byte FDE [0x5a718e0,0x5a719ef). No gate requested.

## Evidence

The consensus state caller [0x2e098e0,0x2e11140) is attributed in the sibling
packet by the source location for state.rs line 550 column 17. At 0x2e0e252 it
passes owner+0x538 and at 0x2e0e261 calls through RELATIVE slot 0x64e8750.
The writer adds 0x108 to that first argument, the exact map offset tested in
0x5a719f0. It loads a u64 at input+0x78 and a u32 at input+0xa4 before calling
through 0x64e0990 with a destination at rsp+32. The u32 lands at rsp+44.
At 0x5a7190b..0x5a71924 the four words at rsp become (0,4,0,0).
The call at 0x5a71932 takes a return area at rsp+72, the map, the u64 and
the new row. Its return drives disposal of the old value.

The sign-overflow test at 0x5a71942 selects tree cleanup for 2^63. The
checks at 0x5a7194e and 0x5a71957 skip cleanup for 2^63+1 and zero.
The other path passes the pointer at rsp+80 and capacity shifted left
five bits to the allocator with flags zero. Tree cleanup handles a null
root and loops over 0x51df460 while the returned first qword is nonzero
(0x5a719d6..0x5a719e1). The Rust model infers an optional replaced value
containing a hybrid map, timestamp and 32-bit field. The nested key and
time types are layout hypotheses. Neither the original source names nor
the meaning of the 32-bit field are established.

## Implementation and comparison

`record.rs` declares time and index before the map. Rust lays out the map
first and emits the observed store order. An additional iterator consumer
keeps the tree step out of line. Removing that consumer produces 155 bytes
and loses the inline tree cleanup. The primary object and linked probe
agree outside four four-byte displacements, each with addend -4. The raw
object agrees on 257/271 bytes and on 255/255 unmasked bytes. Placing the
four displacements reproduces 271/271. Object and linked frame extent, CIE,
CFA including padding and exception metadata agree. There is no LSDA or
vtable in the writer. Each one-bit-per-byte mutation fails byte or destination
validation, and truncation is rejected.

| Offset | Object reference | Node destination | Rebuilt vs target callee length |
|---|---|---|---|
| 35 | GOTPCREL Utc::now | 0x64e0990 → 0x1629690 | 264 vs 261 |
| 83 | PLT32 L1Map::insert | 0x4dd3310 | 1199 vs 1238 |
| 141 | GOTPCREL _rjem_sdallocx | 0x64df4a0 → 0x635de30 | 152 vs 165 |
| 247 | PLT32 IntoIter::dying_next | 0x51df460 | 938 vs 938, mismatch |

All four callee implementations remain open in this build. The tree step
has only 138 equal bytes outside its 32 object relocation bytes, out of
906. The rebuilt step starts a descent block before the node-length
comparison. Node #115 loads the length at 0x51df4a0 before the descent
block at 0x51df59b. Raw mismatch offsets and fields are in `census.json`.
Only the writer qualifies. Next identify which build context selects the
observed block ordering in the common tree iterator.

## Reproduce

Linux x86-64, Python 3.12.3, rustc 1.95.0 (59807616e), LLVM 22.1.2.
Uses the same locked offline latency-status base, chrono and jemalloc
dependencies as the sibling packet. Cargo.lock SHA-256
`1e6b730935ac37c4f3fc0eb81f3107f60adf88d9889fc6e8fe601cc9b1c97899`.
Flags and control transformation are in build.sh. Two fresh builds, no
execution of probes or capture. `offline.log` records the shared output.

```sh
d=research/work-items/RE-008-i3926-heartbeat-record-5a718e0
for i in 1 2; do
  bash "$d/build.sh" work/rec14-clean$i
  python3 -B "$d/census.py" work/rec14-clean$i > work/rec14-check$i
  cmp "$d/offline.log" work/rec14-check$i
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -Mintel -d --start-address=0x5a718e0 --stop-address=0x5a719ef artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x51df460 --stop-address=0x51df80a artifacts/node/115/hl-node
```
