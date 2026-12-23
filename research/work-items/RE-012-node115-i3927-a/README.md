# RE-012 #3927 Linux #115 startup height admission

## Question and provenance

When does the inner startup poll consult replica files, enter the local loader,
or release its two inputs on return? Base 2014a59d0c9c9b36d5c2e21766adff8f8faa6645.
Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent MIT Rust. Only the supplied #3927 checklist and checkout were
available for issue review. The behavior gap is real on this revision.
The catalogue seed list is empty. The node-runtime closure records 0x595b1a0.
The earlier RE-012-node115-startup-end-height packet proved the maximum and
admission check. src/node115-replica-end-height implements that check but
ends with a decision enum. This packet uses its actual latest_end_height
reader and adds the caller's two separate gates, panic precedence, loader
handoff and normal completion ownership order. No src or registry edits.

## Observations

ELF VAs, exclusive ends. See offline.log for complete FDE decode counts,
raw SHA-256 values and three RELATIVE bindings. No normalization.
Parent 0x2af0660 calls 0x2b41b70 at 0x2af0a5f with the pointer slot
at +0x568. The latter dispatches through 0x60499c indexed by byte +0x21.
Entry zero goes to 0x2b41baa. It sets both live bytes +0x22/+0x23,
saves +0x10/+0x18 at +0x28/+0x30 and tests bit zero of byte +0.
Set takes the other child (0x2b41c63 calls 0x2adce40), carrying byte
+0x20 through +0x48 to +0x40. Clear saves the +8 height at +0x38.

* At 0x2b41d32 only +1 equal to one reaches the selector. Error tag one
  goes through indirect cleanup at 0x2b41d52 then joins at 0x2b41ecf.
  Success compares unsigned at 0x2b41eb8. Below goes to 0x2b42d07
  with format 0x436a4e before any load. Equality passes.
* The saved height is placed at stack +0x448 in the +0x430 argument
  at 0x2b41edc. Call 0x2b41f2d returns a word saved in rbp and +0x40.
  Local loader identification follows RE-017-node115-restore-input-pair.
  The test at 0x2b41f3a is zero vs nonzero. Zero retains the word
  and inputs and enters setup at 0x2b41f5d, passing the height to
  0x38d8240. Nonzero sets r15 to 2^63, conditionally decrements
  +0x30 then +0x28, clearing both flags. It returns rbp and r15 in
  output words zero and one, then writes state 1 at 0x2b42a0c.
  Parent 0x2af0a72 compares word one with 2^63+1 for pending.

## Replay from repository root

    bash research/work-items/RE-012-node115-i3927-a/replay.sh
    (cd research/work-items/RE-012-node115-i3927-a && sha256sum -c MANIFEST.sha256)

Requires work/index/node-115-fde.tsv. Rust 1.95.0 (59807616e), Python
3.12.3, Capstone 5.0.7, pyelftools 0.32. Inspection with GNU binutils 2.42

    objdump -d -Mintel --no-show-raw-insn --start-address=0x2b41b70 --stop-address=0x2b43283 artifacts/node/115/hl-node
    readelf -rW artifacts/node/115/hl-node | grep -E '^0+64e(7720|7728|4f30)'

Replay builds offline with two jobs, exercises a missing root, five corrupt
names hiding a sixth valid candidate, compressed suffix exclusion and the
41/42 threshold. The static comparator follows decoded branch targets with
manually lifted input and flag relations. It compares 4 selector values x
256 mode bytes x 6 probe scenarios including high-bit and max values.
The last five lines count disagreements after separately changing the bit
mask, mode constant, unsigned equality edge, continuation branch and first
release source in memory. The captured ELF is only read as data.
Initial make doctor ran (Ghidra unavailable). make verify passed artifact
and import validation before Boat timed out in verify_packets.py. Full
repository checks remain centralized.

## Limits

The model assumes a fresh poll, normal helper returns, warm global at
0x64f01d8 and two live references with other owners. Release events model
decrements, without last-owner destruction. The assertion trace stops
before unwind. OtherChild and ContinueLocal retain inputs at cut points.
The loader is injected, with no state decoding, scheduling, later polls,
process exit, or claim about unused payload bytes. Noncanonical bytes
are branch controls only. Inner mode is distinct from CLI mode. In
particular RE-012-node115-nonvalidator-mode2-startup-route shows CLI
tag 2 bypasses this entire poll. No native execution, registerable
byte window, equivalence claim or gate change.
