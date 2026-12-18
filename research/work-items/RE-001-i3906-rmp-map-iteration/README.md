# RE-001 #3906 — Owning tree iteration in MessagePack cleanup

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Which layout changes affect the owning iterator? The table lists both
instances of each complete function, ordered by the IO error destination
0x189e140 then 0x48722a0.

| Map offset | List stride | Cleanup pair | dying_next pair | Raw per body |
|---|---|---|---|---|
| 0 | 184 | 0x187a060 / 0x484ed30 | 0x2446d20 / 0x51e5790 | 217/235 |
| 0 | 40 | 0x187b690 / 0x4850340 | 0x2444fa0 / 0x51e06d0 | 233/251 |
| 24 | 40 | 0x1883440 / 0x4857e90 | 0x2444fa0 / 0x51e06d0 | 233/251 |

The high-bit capacity sentinel selects a tree. A present root seeds
both ends of the owning iterator. The loop passes rsp+8 as iterator
and rsp+80 as result storage until its first word is zero. Shifting
the map by 24 changes the loads and error table displacements but
preserves the iterator target. The wider list changes both the scale
and the registered 938-byte child. The next capacity value selects
a seven-way MessagePack error table. Concrete key and value identities
are open. The array types model widths only.

The Rust probe also exposes IntoIter::next to keep dying_next out of
line. Rebuild uses opt 3, ThinLTO, two codegen units and inline threshold
225 with base, wide and shifted builds. Replay checks 18 stack arguments,
42 table entries, 30 compiler destinations and one mutation per byte.
Totals are 1366/1474 raw and 1354/1354 outside fields. No child or table
credit. No captured code runs.

With the pinned index, Rust 1.95.0 x86_64-unknown-linux-gnu and
Capstone 5.0.7, run from the repository root

    python3 research/work-items/RE-001-i3906-rmp-map-iteration/verify.py
    python3 -m unittest discover -s tests -p test_rmp_map_iteration_115.py
