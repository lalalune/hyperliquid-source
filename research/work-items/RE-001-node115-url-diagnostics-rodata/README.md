# RE-001 #3929 · URL diagnostic dispatch and text

Foundation, Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4ff10581f1 plus the [URL literals](../RE-001-node115-url-literal-rodata/).
Can the expanded [URL probe](../RE-002-node115-url-text-link/) account
for the five-byte gap, adjacent diagnostics and their dispatch order?

## Reproduce

Linux x86-64, Python 3.12, pyelftools, Capstone 5.0.7, GNU binutils
2.42, Rust 1.95.0. Static analysis from the root. Use the existing
locked URL 2.5.4 profile, including its save-temps and prefix remaps.

```sh
p=research/work-items/RE-001-node115-url-diagnostics-rodata
u=research/work-items/RE-002-node115-url-text-link
export CARGO_BUILD_JOBS=3
git show 230b8c90b297dc71bcf1104d96d5a42bc6e7750f:research/byte-windows.json >work/url-base.json
for out in work/diagnostics-a work/diagnostics-b; do
    export CARGO_TARGET_DIR="$PWD/$out/expanded"
    bash "$u/compile.sh"
    python3 -B "$u/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry work/url-base.json
    python3 -B "$p/diagnostics.py" "$out" --switch >"$out/switch.log"
    python3 -B "$p/diagnostics.py" "$out" >"$out/literals.log"
    cmp "$out/switch.log" "$p/switch.log"
    cmp "$out/literals.log" "$p/literals.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Add `--register` to both diagnostics commands to regenerate the data
shards. Run the switch command first. A preliminary replay during
compilation failed to find the object for the path method. Both
completed builds reproduce the pinned report and linked images.

## Evidence and implementation

ELF VAs equal file offsets. Ends exclusive. The 23 records in the
expanded link give the section numbers and prior code relocations.
Check the object and target hashes, code-section placement over 57
FDEs, and full relocated code for the 23. Eight prior updates record
a length instead of an end. Then resolve local PC32 references to
complete, unmerged input sections via the actual RIP operands. Require
zero symbol offset, addend −4 and consistent destinations. The linked
code layout supplies no literal bytes.

| Range | Size | Registered consumers | Input |
| --- | ---: | --- | --- |
| 0x94fe60..0x94feea | 138 | 0x5d01f00, 0x5d02040, 0x5d02200 | Three assertions and diagnostics |
| 0x94ff70..0x94ffc0 | 80 | 0x5d02440 | Ten Debug name lengths |
| 0x950354..0x95037c | 40 | 0x5d0a2e0 | Ten Display branches |
| 0x950423..0x950428 | 5 | 0x5d02470 | Core Error formatter |
| 0x9504f1..0x95060b | 282 | 0x5d0a2e0 | Ten Display messages |
| 0x95081e..0x9508d0 | 178 | 0x5d0cd50, 0x5d0cea0 | Four alloc boundary diagnostics |

The expanded url-1 section 89 is addressed at 0x5d0247b. This links
the previously excluded `Error` bytes to a rust-core function. The
Display LEA at 0x5d0a2e3 addresses the gap between the URL parser
and SchemeType switches. Place ten PC32 addends from the object at
the target code and table VAs. Require distinct local instruction
starts. Every 25-byte arm loads a specific message and its exact byte
length, then tail-jumps through the formatter. The physical order
differs from the tag order. For example tag 1 reaches +169, tag 4
reaches +44 and tag 9 reaches +69. The object Debug table supplies
the variant names, with all ten lengths checked independently.

## Results and limits

[Switch records](records.json) and [literal records](literals.json)
bind 723 bytes to 20 sections. [Switch log](switch.log) and
[literal log](literals.log) include the full arm walk. The two builds
agree without masks. Shift by either sign of four bytes for the
switch or one byte for a literal and the comparison fails. Low-bit
changes at first, middle and last positions fail. No credit for the
Debug name pointers or name pool, merged constants, vtables, calls,
additional code or unwind. The identity gate stays open. Next resolve
the merged Debug labels without choosing a placement from target
table bytes.
