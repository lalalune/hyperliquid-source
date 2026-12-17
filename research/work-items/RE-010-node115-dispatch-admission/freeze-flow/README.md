# RE-010 #3924 • Freeze iteration and failure paths

Action-dispatch, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at fcb2b569f82a6a03b2c7fad38627f0796e1b7614. Static comparison.
The earlier freeze-switch retained two builds and the dispatch checks.
This follows both outcomes of every conditional, both indirect jumps
and the failure edges of the entire 0x2c202b0..0x2c206ab ELF FDE.

## Replay from repository root

~~~sh
q=research/work-items/RE-010-node115-dispatch-admission/freeze-flow
sha256sum -c "$q/inputs.sha256"
python3 -B "$q/flow.py" > "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Python 3 with Capstone 5 and the preceding rustc 1.95.0 edition 2021
-O -Coverflow-checks=yes build. Two synthetic tests run on the new
build. Compare compiler output against ../freeze-switch/compiler.hex.
No captured execution. paths.json records original target bytes, Rust
hash, ELF relocation bindings, panic data, controls and paths as
[target offsets, Rust offsets, rule, successor offset pairs].
Addresses in paths are relative to each body. RIP destinations are VAs.

## Evidence and interpretation

229/235 target and 228/234 Rust instructions visited. Four unreachable
NOPs and two UD2s on each side. Follow jumps, skip alignment, pair
unsigned conditions by truth even when reversed and compare raw bytes
elsewhere except for the following explicit checks.

* At +0x3e both compute spot +0x90 into stack +0x20 and load height
  before the first descent. RCX and RDX are scratch until reassigned.
  The height-zero path moves RAX to R15 before clearing EAX and R13D,
  with the independent R13D reset scheduled earlier on target. The
  multiple-of-eight branch goes to +0x3ab versus Rust +0xe2.
* At +0x260 versus +0x270 two independent cursor moves commute.
  Market words 0 and 1 admit the earlier low-bit comparison.
* All eight RIP fields map to the two table references, pair through
  0x64e7a88 to 0x3c48920, dynamic memcmp, and two Location/unwrap
  pairs. 0x64df830 resolves to 0x1680c10 with the Option panic text.
  0x642fbc0 matches the compiler's navigate.rs path, line 534 column 47.
  0x64768d8 is spot_meta.rs line 119 column 33 versus model.rs 30/40.

Twenty-four mutations rejected across target, object and bindings.
This is structural evidence under valid keys, ABI scratch lifetimes,
opaque callees and nonreturning panic. It excludes unwinding and
callee equivalence. Raw bodies remain 1019/1017, with no masks,
registration or gate. Next trace the result tag to the class call
and rejection path at each handler.
