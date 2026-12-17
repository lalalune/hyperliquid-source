# RE-001 #3929 — translate-abci-state completion and failure diagnostics

Node-runtime / ABCI, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2d8f0b6cfa8d79142705eb067cb78b8dcb22eef9. MIT offline analysis.

## Reproduce

Change types: non-ui

Test results: Linux Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42,
rustc +1.95.0 -O --edition=2021 --emit=obj,link. From repository root

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/translate-diagnostics
python3 -B "$q/check.py" >work/translate.log && cmp work/translate.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) records FDE hashes, actual
instruction bytes, negative controls, fixtures, compiler and placed
hex. Only a synthetic Rust formatter and path classifier run. No file
output by the probe, captured code, node state or Cargo dependencies.

## Evidence

Proof of change: [RE-009](../../RE-009-abci-state-export-115/) left
indirect completion helpers open after the two state-release calls.
Follow command word 4 from both [dispatch](../../RE-012-node115-cli-command-target-table/)
entries through stdout and both failure destinations per entry.
ELF VAs, text offset VA minus 4096, rodata identity, relro minus 8192.
The selected frame triples at +200 and +224 are consumed in the same
order as Command::TranslateAbciState in src/node-runtime/src/cli.rs.

| Stack offsets, decimal | A 0x2ae4ebc | B 0x2cdefb5 |
|---|---:|---:|
| input / output | 48 / 16 | 32 / 0 |
| state pointer then timestamp storage | 208 | 400 |
| filename argument pairs | 80 | 768 |
| nested arguments | 176 | 64 |
| borrowed program label | 816 | 1024 |
| outer arguments | 896 | 96 |

On read failure (AL bit 0 set), the saved RDX goes to unwrap_failed
via node/src/hl_node.rs:205:88. On export failure (nonzero RAX),
the error goes there via 206:71. The two variants use different
Location and vtable addresses. On zero export return, state release
precedes Utc::now and the [shared label](../startup-label/). Both
date strings encode UTC milliseconds. The inner template at 0x437b17
formats the same input and output that supplied read and export.
Only that message passes through [LimitedDisplay](../startup-budget/)
before the WARN envelope at 0x43460d. A successful read followed by
exact /dev/null output reaches the same success diagnostic without
serialization. Success alone cannot demonstrate a written checkpoint.

## Implementation and comparison

The offline TranslateAbciState arm in src/hl-node/src/main.rs writes
state_summary_json and reports height or exit 4. RE-012 should join
the state reader/exporter, preserve raw path spelling and distinguish
both unwrap sites before adopting this diagnostic. The target text is
“successfully translated abci state {} -> {}” including both filenames.

The probe extracts classify_checkpoint_path and its enum/constants from
src/node115-abci/src/state.rs and embeds src/node115-base/src/limited_display.rs.
Compare only SkipDevNull versus other, plus the entire successful
message using synthetic clock and program strings. Decode both ELF
templates independently. 113 cases pass twice, including path aliases,
exact exhaustion and multibyte splits in both strings. Inputs assume a
successful read and ordinary returns. Long names test formatting only.

Both String adapters match 16/20 before and 20/20 after GOTPCREL
S+A-P to Formatter::pad. No masks. Two shifted slots fail, as do
34 caller displacement mutations. Existing windows only.

## Results and limitations

Two bounded successful slices and four error setups. No proof of
serializer identity, timestamp rendering, panic propagation, full poll
equivalence or new gate. Next resolve the error vtable formatter and
which error payloads survive the read/export distinction.
