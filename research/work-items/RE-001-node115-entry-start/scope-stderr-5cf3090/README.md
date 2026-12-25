# RE-001 / #3929 – Where does the failing thread diagnostic go?

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Node runtime to foundation, base fe8aac06fd77a9d073661c0aa03cd41aff362a42.
Independent MIT writer.rs with the licensed rustc 1.95.0 std implementation
(59807616e, LLVM 22.1.2), packet replay.py and sibling scope-release-5ce8660
ELF readers. No Cargo dependencies or component modifications.

## Reproduce

At repository root with work/ available, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU readelf 2.42 and the above x86_64-unknown-linux-gnu rustc.

~~~sh
p=research/work-items/RE-001-node115-entry-start/scope-stderr-5cf3090
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" >work/diag.log && cmp work/diag.log "$p/offline.txt"
~~~

## Evidence

Change types: non-ui
Test results: two identical rustc object builds, 184 synthetic cases and
442 single-bit inequality checks in offline.txt. The only executed Rust
is rustc --edition=2021 --test writer.rs with fake write and errno.
Runtime logs: offline.txt contains ELF VA disassembly, original bytes,
object relocations, target RELATIVE and GLOB_DAT records and results.
Proof of change: scope-notify-5cfc3e0 resolved the message and call only.
The catalogue's log4rs label at 0x5cee210 alone cannot identify this sink.
A zero-sized std::io::Write probe reproduces the wrapper without log4rs.

At 0x5cfc50e the caller passes 0x94dbcb and 0x7d alongside a stack address.
The wrapper builds a two-word adapter and passes the last two arguments
as RDX/RCX via 0x64df6f0. The odd-tag branch at 0x168051d reaches 0x168068b.
It shifts 125 right once, then jumps through vtable +24 with 62 bytes.
RELATIVE 0x64c6600 selects 0x5cf3090. That method loads write and
__errno_location through 0x64dffc0/8 and calls write with EDI=2.
This proves the descriptor choice. Its runtime destination is unknown.

A short positive count advances the pointer and reduces the remaining length.
At 0x5cf311d errno 4 selects cleanup and retry. Other errors encode errno
in the upper word with tag 2. Zero progress selects 0x64c6428, referring
to the 28-byte write failure text. The adapter replaces its error at +8.
The wrapper returns zero for success, releases any residual error, and
routes failure without an error to panic_fmt. The caller forwards RAX to
0x5cf89c0 and calls the abort slot. Unwind ownership is covered separately
in scope-payload-5cf7b10.

## Implementation and comparison

Each row spans the entire readelf FDE. The only adjustments apply object
PC32, PLT32 and GOTPCREL relocations using destination minus field VA
minus four. No masks. The log identifies each operand and destination.

| ELF VA | Object/target length | Raw equal | Placed equal |
| --- | --- | --- | --- |
| 0x5cee210 report | 142/142 | 116 | 142 |
| 0x5cf1e40 adapter drop | 14/14 | 10 | 14 |
| 0x5cf1940 write_fmt | 19/19 | 13 | 19 |
| 0x5cf3090 write_str | 201/243 | unmatched | unmatched |
| 0x5cf17c0 write_char | 184/372 | unmatched | unmatched |

The three aligned bodies match 139/175 raw and 175/175 placed. Full
mismatched outputs are retained separately. The report LSDA matches 36
bytes including padding. The 48-byte vtable and 24-byte panic location
match file storage with zero pointer fields. Each object absolute writer
is paired with its target RELATIVE addend separately. The 86-byte panic
text and 73-byte std/io/mod.rs path match, including the rustc revision.
The source location holds line 648, column 17. Tests cover all 61 splits
with interruptions before and after partial progress, then completion,
zero or errno 5, plus empty input.

## Results and limitations

No registration or gate requested. Existing dependency entries overlap.
The vtable maps method roles, with two unequal bodies in this build.
Error drop internals, external libc, original types and caller suffix
identity remain open. Next compare the interrupted-result drop at
0x5cee460 against the by-value error cleanup at 0x5cf1a20 to isolate
the stack and call differences in write_str.
