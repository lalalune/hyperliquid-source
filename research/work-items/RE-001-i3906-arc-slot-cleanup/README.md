# RE-001 #3906 · Arc cleanup for boxed 48-byte slots

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a40c2232b0791a66014e73006f6696cc74b3e7d4`. All addresses are ELF VAs.

The [Arc payload study](../RE-001-node115-alloc-arc-drop-slow-payloads/)
left `0x5a8e5b0` open. The [message cleanup study](../RE-012-node115-runtime-high-nv-reject/)
already reproduced `0x5a52890` for #3927. Its frame is a control here.
Only `[0x5a8e5b0,0x5a8e750)` is new, under foundation / rust-alloc.

## Evidence

Three last-owner branches at `0x5a3b045`, `0x5a3b062` and `0x5a3db0c`
reach this body via the same relocated slot `0x64ebf98`. The pointer
and count are at +16 and +24 from the allocation base. The loop tests
a tag at +8 within each 48-byte slot and releases a two-word value
at +16. A null first word selects the plain owner at +24. Otherwise
the first owner and optional second owner have distinct slow releases.
The array free uses 48 times the count. The last weak release frees
136 bytes, including the two count words.

The first release at +113 can unwind to +267. That path drops the
optional second owner of this same slot, then checks each remaining
slot and calls the control body at `0x5a52890` on its embedded frame.
The exception table routes a second unwind in [+400,+408) to +410.
The replay compares both complete CIE and CFA programs, personalities,
LSDA encodings, sites and filters. The PLT entry resolves to
`_Unwind_Resume`. The three inner release slots agree in both functions.

The independent Rust model uses a real outer Arc and boxed slice.
The allocator shim follows the [collector probe](../RE-001-i3906-btree-key-collector/probe.rs).
The three inner owners model an atomic decrement and an external last
release. Their ABI declarations express the observed unwind boundaries.
They do not identify the original language ABI, establish that an
external function can never panic, or recover the payload's business type.
Allowing the other two releases to unwind changes 416/142 bytes to
432/148. The 13 trailing words are opaque.

## Reproduction

From the repository root with Python 3 and rustc 1.95.0 plus the
x86_64-unknown-linux-gnu standard library, run

```sh
d=research/work-items/RE-001-i3906-arc-slot-cleanup
python3 "$d/replay.py" | diff -u "$d/offline.log" -
python3 -m unittest discover -s tests -p test_arc_slot_cleanup_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Two clean builds produce the same raw bytes, relocations and unwind
records. The 416-byte function has 382 raw-equal and 372/372 fixed
bytes. The verifier applies nine GOTPCREL and two PLT32 fields, each
with addend -4, to the compiled symbol. The resulting 416 bytes match
exactly. The existing 142-byte control has 127 raw-equal and 122/122
fixed bytes, then 142/142 after placement. No target code runs.
`--write` regenerates records.json and placed.bin.
