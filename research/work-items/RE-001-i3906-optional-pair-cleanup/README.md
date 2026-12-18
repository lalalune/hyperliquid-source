# RE-001 · Nested optional fields on five cleanup paths

Foundation #3906, rust-core. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All addresses are ELF virtual addresses. The captured binary was read
statically and never executed.

The [EVM inventory](../RE-011-i3922-evm-rpc-owned-inventory/inventory.tsv)
lists five callers for 0x22fb520. The question is whether one Rust drop
model can explain the order of the two releases and the distinct guards.

## Evidence

At +4 the 89-byte function reads a word at offset zero. Value 3 skips
both releases. Otherwise +13 loads the capacity at object offset 24.
A nonpositive signed value skips the first release. Positive capacity
releases the pointer at offset 32. The saved tag is then compared with
2 and tested for zero. For tag 1 a nonzero length at offset 16 leads
to a tail release of the pointer at offset 8. The call and jump resolve
via slot 0x64df4a0 to 0x635de30.

Each 2,500-byte caller has the same two cleanup entries in its exception
table. verify.py decodes the variable-length call-site records and
checks the instruction boundaries and argument setup from both landing
pads. The ten direct calls resolve independently to 0x22fb520.

| Protected offsets | Landing pad | Argument | Call offset |
| --- | --- | --- | --- |
| [905,914) | +2400 | R13 | +2406 |
| [2022,2038) | +2203 | pointer at RSP+24 plus 16 | +2215 |

The five starts are 0x22d02d0, 0x22d3e70, 0x22d4840, 0x22d5210 and
0x22d6660. The parent functions and exception tables receive no credit.

## What the build distinguishes

The probe keeps the compiler-generated drop_in_place function for an
optional pair. Its first declared field is an optional byte vector.
The second is an optional borrowed or boxed string. The compiler puts
the second field first in memory while preserving declaration order
for destruction. Two additional builds vary one source choice each.

* A tuple in the same declaration order has the same extent and both
  relocations, but 14 other bytes differ, including the field offsets.
* Cow<str> in place of the optional vector has an identical object body.
  The precise buffer type remains unknown. Following construction sites
  would help distinguish a borrowed view from an absent buffer.

One registered function, zero raw-equal, one relocation-qualified and
zero unmatched. All 81 bytes outside the two four-byte GOTPCREL fields
agree. Raw equality is 81 of 89 bytes. Each byte is mutated individually
and must fail comparison or change a verified slot. No original type,
business behavior or acceptance gate change is inferred.

## Replay

Use make fde-index, the pinned ELF, Python Capstone and rustc 1.95.0
with x86_64-unknown-linux-gnu installed. From repository root run

    p=research/work-items/RE-001-i3906-optional-pair-cleanup
    python3 "$p/verify.py" > /tmp/optional-pair.log
    cmp /tmp/optional-pair.log "$p/offline.log"
    python3 -m unittest discover -s tests -p test_optional_pair_cleanup_115.py
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The optional --emit flag refreshes the archive, record, shard and index.
