# RE-009 #3910 storage • empty checkpoint height set diagnostic

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fc1154f3f11e104e43a92b7ba9a85c1071cebd20. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: the parent records.json preserves the 866-byte candidate
for the 181-byte BTreeSet<String> Debug callback. Keeping the entries
specialization callable across ThinLTO now reproduces 169/181 raw and
169/169 outside three rel32 fields. The owned diagnostic in main.rs
selects the callback via PC32 at +20. In the scan FDE 0x4468e30..0x44699c0
the corresponding LEA at 0x446968e selects 0x457dcf0..0x457dda5.
The opening and closing PC32 references bind to core object bytes 7b
and 7d at 0x46eadb and 0x46e84c. PLT32 at +134 reaches 0x41c6d50.
The Rust entries helper still differs (896 vs 585). Indirect writes via
vtable +24, caller identity and linked layout remain open.

Test results: two builds agree. Empty, singleton and two larger sets
exercise duplicate suppression, sort order, quote escaping and UTF-8
against the integrated ScanError display and independent expected strings.
181 one-bit mutations including operands and one truncation rejected.

Runtime logs: offline.log has tool versions, raw target disassembly,
fixture and comparison results. Only rebuilt Rust executes.

## Reproduce

From repository root with Python Capstone and rustc 1.95.0 installed.

```sh
q=research/work-items/RE-009-node115-checkpoint-scan-errors/set-formatter
w=$(mktemp -d work/fmt.XXXXXXXX)
bash "$q/run.sh" "$w" > "$w/log"
cmp "$w/log" "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Propose rust-alloc 0x457dcf0 to coordinator. records.json indexes compiler.hex
in decoded bytes. No gate requested. Next separate iterator advancement
from the DebugSet entries loop and verify the pretty-print table.
