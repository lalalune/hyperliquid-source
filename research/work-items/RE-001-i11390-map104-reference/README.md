# RE-001 #11390 · A borrowed Debug formatter with 104-byte map rows

Foundation, rust-core. Linux x86-64 node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `e558ef9e57044b574eaedf34351c5647cdc0fb97`.

The [104-byte entries probe](../RE-001-i11390-p03-l1map-debug-map-rows/)
already identified the 325-byte caller at 0x4d9a780 but registered only
its callee. [Wave 7](../RE-012-i3927-node-runtime-dec24-wave7/) compiled
the adjacent 328-byte reference formatter for **24-byte** rows. Does a
reference to the 104-byte model account for this caller, including
all six relocation fields?

## Result

The complete FDE at 0xf20808 covers **[0x4d9a780, 0x4d9a8c5)**.
The [build and replay](replay.py) makes one edit in a temporary copy of
the MIT harness-b probe. It takes the address of
`<&L1Map<Key, Signature> as Debug>::fmt` with the additional reference.
The iterator and model definitions stay unchanged. The resulting
STT_FUNC has 325 bytes. Before placement 302 bytes agree, including
301/301 outside the relocation fields. All **325/325** compare raw
equal after placement. The CIE and CFA program agree and both sides
lack a personality and LSDA. This adds one window. No helper credit,
owner change or acceptance gate is requested.

At 0x4d9a78a the formatter loads the pointee into R14. After the
opening brace the negation at 0x4d9a7bd distinguishes the tree niche.
The deque path scales the three boundary indices by 104 at 0x4d9a821,
0x4d9a828 and 0x4d9a82f. Both paths form an iterator at RSP+16 for
the call at 0x4d9a875. The helper compares to the previously recorded
474-byte body for 24-byte keys and values starting at +24. The checks
after the call distinguish an output error from a partial entry and
a completed map. The last two paths panic or write the closing brace.

## Separate binding evidence

[object.json](object.json) records the unplaced compiler body, all six
symbols, their definitions, relocation types and addends, and unwind
bytes. Source offsets are decimal. The placement calculation writes
`destination - (start + offset + 4)` to each zero disp32 in the
compiler output. It never reads the corresponding target field as a
placement input. All six addends are −4.

| Offset | Kind | Destination | Evidence |
| ---: | --- | --- | --- |
| 23 | PC32 | 0x46eadb | Opening brace |
| 246 | PLT32 | 0x50ed260 | The same build emits the exact archived 104-byte-row entries object body |
| 280 | PC32 | 0x46e84c | Closing brace |
| 303 | PC32 | 0x46e84f | All 46 bytes of the partial-entry message |
| 310 | PC32 | 0x6407830 | Location in builders.rs, line 1201, column 13 |
| 321 | GOTPCREL | 0x64df6b8 | RELATIVE to panic_fmt at 0x1680e80 |

The five common destinations come from the separate Wave 7 caller at
0x4d9a8d0, with its own digest and previously recorded bindings. The
Location comparison follows the object R_X86_64_64 and linked
RELATIVE pointer to the complete 80-byte source path plus terminator.
For both helper definitions the replay checks complete extents
and code outside their own relocations. Their transitive references
are outside scope. The bindings test a layout hypothesis informed by
prior comparisons, not an independent prediction of linker order.

## Reproduce

From repository root with the pinned artifact. Tested on macOS arm64
using Python 3.14.5 and rustc 1.95.0 with x86_64-unknown-linux-gnu
installed. The script uses two source files, four codegen units, ThinLTO,
opt-level 3, v0 names, checked overflow and /usr/bin/true as a no-op
linker. Neither executable runs. Two fresh builds reproduce
[placed.bin](placed.bin), the object record and [offline.log](offline.log).

```sh
p=research/work-items/RE-001-i11390-map104-reference
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py"
python3 -B -m unittest discover -s tests -p test_map104_reference_115.py
```

Use `--write` only for initial capture. The repository comparator
rejects all 325 one-bit changes with no masks, each shifted destination
and the adjacent formatter's entries callee at 0x50ed9e0. The tests
also change the opening delimiter, entries definition, path, relocation
kind, unwind program and stride. The model fixes sizes but cannot
identify original type names, the incoming caller or actual key and
value semantics. Next resolve the incoming reference to the formatter.
