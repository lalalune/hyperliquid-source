# RE-012 #3911 | Can one delay report preserve both guarded timestamp drops and the number writers?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9167f365fb including 163bb867d3. ELF virtual addresses throughout.
Static reads and offline reconstruction only. Only the independent Rust
test harness executes.

## Evidence

[The counts build](../seconds/) matches the 791-byte frame but its 326-byte
timestamp calls a 211-byte Option destructor. The [timestamp build](../timestamp/)
gets the guards but emits 806 and 610 bytes for the two entries. Checking
these in isolation misses the code placement constraint.

The drain 0x47718a0 calls 0x47744e0 at 0x4771af3. Frame operands at +82 and
+364 lead to the timestamp [0x4779470, 0x47795c0) and sequence
[0x4776230, 0x4776ddc). In the timestamp, 0x4779520 and 0x47795a8 both
test rdi and skip five bytes on zero. Both calls at 0x4779525 and 0x47795ad
reach [0x4779250, 0x477931e). The formatter adapter's drop slot at
0x6496c30 goes through 0x4779240 to that same function. The 41-byte
timestamp LSDA includes six call sites and agrees in the rebuild.
The sequence reaches the 326-byte payload at 0x4771750, whose operands
at +76, +118 and +159 call 0x4777ad0 once and 0x47781a0 twice.

## Implementation and comparison

[build.py](build.py) keeps two additional destructor addresses live in
the seven-unit Rust report. The generic numeric unit references
`Result<String, serde_json::Error>` cleanup and a separate module references
`serde_json::Error` cleanup. These are compilation hypotheses. They do
not identify historical Rust modules or show that the node stores these
two intermediate types. The underlying report, locks, lazy writer and
single-unit zmij profile come from [lazy](../lazy/) and [seconds](../seconds/).
No code bytes are supplied to the compiler.

* Removing just the separate error root puts the guard back inside the
  211-byte Option drop. The frame stays 791 bytes and the timestamp loses
  ten bytes. Removing just the result root gives an 815-byte frame and
  a 316-byte collect_str instead.
* With both roots, two links reproduce the same addresses and records.
  [offline.log](offline.log) gives native VA, linked VA, extent, raw equal
  bytes, field count and LSDA presence per function. [records.json](records.json)
  retains the bytes, masks, controls and resolved addresses. Repeated checks
  of helpers through different parents do not contribute additional rows.
* The bounded set comprises 42 distinct reachable FDEs on each side,
  16,344 bytes, 15,198 raw equal. Two bodies are raw equal (0x4779240
  and 0x167e030), 40 further bodies agree outside relocation fields.
  All 15,036 bytes outside 327 four-byte .rela.text operands agree.
  CFI agrees under the parent checker's CIE personality displacement
  exclusion. No stack, instruction or branch edits. The 0x4766510 unwind
  program now agrees without the four trailing NOPs of the separate build.
* [check.py](check.py) follows displacements across the individual
  comparisons, including GOT and formatter dispatch to selected bodies.
  It rejects moving any of the 41 reached bodies by one byte, and runs
  the sibling comparators' byte, extent and data controls. The reconstructed
  tests exercise fractional timestamps, newline capacity boundaries,
  65 tree rows, u64 maximum, signed zero, subnormal and nonfinite values.

## Replay

From the repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12.3 and GNU binutils. Cargo uses only locked offline dependencies.
The lazy build produces the split-file-a sources. The unified links use
seven report and sixteen driver codegen units, ThinLTO, overflow checks,
opt-level 3 and --emit-relocs.

~~~sh
p=research/work-items/RE-012-i3911-writer-drain
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4779470 --stop-address=0x47795c0 artifacts/node/115/hl-node
python3 -B "$p/lazy/build.py"
python3 -B "$p/unified/build.py"
python3 -B "$p/unified/check.py" >work/unified-3911.log
diff -u "$p/unified/offline.log" work/unified-3911.log
(cd "$p/unified" && sha256sum -c MANIFEST.sha256)
~~~

## Limitations

The links merge 0x1538380 with 0x14c4d00 and 0x14cac50 with 0x4787e90.
Only one body per merged pair enters the totals. There is no global
one-to-one layout match. Clock, cadence, allocation, open, dynamic data,
panic paths and further callees outside these rows still require work.
This set includes shared dependencies. No new registrations, component
denominator or identity gate change. Next resolve the outer writer drop
at 0x4770570 (456 vs 213 bytes) while retaining the 354-byte lazy writer.
