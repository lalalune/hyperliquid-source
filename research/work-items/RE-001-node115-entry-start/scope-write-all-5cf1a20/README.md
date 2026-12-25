# RE-001 #3929 / Can std write_all supply the missing writer data and drops?

Linux x86-64 #115, node runtime to foundation, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 25345a4e63be373dd084b17b7f183e871611a804. Independent MIT adapter.rs
reuses this task's scope-stderr sink model and scope-error allocator
probe with licensed Rust std. No component changes.

## Reproduce

From repository root with work/, Python 3.12, pyelftools 0.33, Capstone
5.0.7, GNU readelf 2.42 and x86_64-unknown-linux-gnu rustc 1.95.0
(59807616e, LLVM 22.1.2). Only synthetic test binaries run.

~~~sh
e=research/work-items/RE-001-node115-entry-start/scope-write-all-5cf1a20
(cd "$e" && sha256sum -c MANIFEST.sha256)
python3 "$e/replay.py" >work/adapter.log && cmp work/adapter.log "$e/offline.txt"
~~~

## Evidence

Change types: non-ui
Test results: 64 new cases via rustc --edition=2021 -O --test adapter.rs.
Runtime logs: offline.txt starts with the scope-writers-5cf17c0 replay
and its 157 controls. The standard write_all section records both
double builds, raw object bytes, ELF VA comparisons and failed extents.
Proof of change: the previous local location disagreed at 0x64c6440
and its retry wrapper measured eight bytes. Both writer relocations
now name the same exact 209-byte pointer destructor in their own object.
The two 24-byte records at 0x64c6428 and 0x64c6440 match including
zero pointer fields. RELATIVE addends resolve to matching 28-byte text
at 0x94d44a and 73-byte std path at 0x43870c, line 1881 column 36.

## Implementation and comparison

A private owner transfers the previous error by value once during drop.
Standard write_all retains the retry Result on stack. The first adapter
word stays opaque. The test injects interruption, partial writes across
one to four UTF-8 bytes, zero, errno 5, completion and excessive counts.
A panicking old payload checks that replacement survives unwind. Success
and bounds failure preserve that payload. Every payload drops once.

Both cdylib objects use -O --emit=obj --cfg pointer with LLVM
inline-cold-callsite-threshold=500. Only inline-threshold varies.
The table gives byte counts for complete FDEs at known destinations.

| VA | Role | 225 raw / placed | 325 result | Target extent |
|---|---|---:|---|---:|
| 0x5cf3090 | string | 217 / 243 | 208 bytes, unequal | 243 |
| 0x5cf17c0 | character | 348 / 372 | 352 bytes, unequal | 372 |
| 0x5cee460 | retry | 194 / 209 | unscored | 209 |
| 0x5cf1a20 | dispose | 15 bytes, unequal | 191 raw, 206 placed | 206 |

The writer PLT32 fields identify the actual local sections. The same
dispose symbol has different bodies across builds. At 225 the pointer
helper and writers agree in one object. Both dispose calls still use
the target destination for placement. No object splicing or masks.
All PC-relative fields use destination minus field VA minus four.
The four selected exception tables match 72 bytes in total.
Each placed body, table and compared record has one flipped-bit test
per byte. Baseline swaps check the two destructor destinations.

## Results and limitations

No single build demonstrated all four bodies. These comparisons overlap
existing dependency windows. No new registry or acceptance credit.
External allocator, libc, original types and whole link remain unresolved.
Next isolate the compiler unit boundary between dispose and retry and
check for simultaneous matches without replacing any emitted section.
