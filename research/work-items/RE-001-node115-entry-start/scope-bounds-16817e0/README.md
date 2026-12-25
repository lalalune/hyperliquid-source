# RE-001 #3929 / Which writer exits install a replacement error?

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Node runtime to foundation. Base cce3a5391f22294be9410acbf9f6438bc5258e9a.
Independent MIT limits.rs, sibling scope-stderr-5cf3090 writer probe and
scope-release-5ce8660 ELF readers. Rust 1.95.0 (59807616e, LLVM 22.1.2)
licensed sysroot core archive and member hashes appear in offline.txt.

## Reproduce

From repository root with work/, Python 3.12, pyelftools 0.33, Capstone
5.0.7, GNU binutils 2.42 and x86_64-unknown-linux-gnu rustc.

~~~sh
p=research/work-items/RE-001-node115-entry-start/scope-bounds-16817e0
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" >work/bounds-final.log && cmp work/bounds-final.log "$p/offline.txt"
~~~

## Evidence

Change types: non-ui
Test results: 977 one-bit controls and 40 synthetic writes passed. Only
rustc --edition=2021 -O limits.rs executes as a fixture, using a fake sink.
Runtime logs: offline.txt contains complete ELF VA disassembly, relocations,
raw objects for both compared core functions, exception rows and outputs.
Proof of change: scope-error-5cee460 found replacement stores on unwind.
Here the FDE augmentation fields resolve to call-site tables 0x4042ec
and 0x404034. Decoding all three ULEB rows per table identifies the only
ranges that select those stores. Ends are exclusive.

| Writer | Protected interval | Landing pad | Unprotected retry | Unprotected bounds call |
|---|---|---|---|---|
| write_str | 0x5cf3147..0x5cf314c | 0x5cf3177 | 0x5cf3125 | 0x5cf3171 |
| write_char | 0x5cf18f8..0x5cf18fd | 0x5cf1928 | 0x5cf18d5 | 0x5cf1922 |

Both action-zero cleanups store RBX at adapter+8 then resume. Only
the old error's destructor is covered. The subtract-and-borrow branches
at 0x5cf30f3 and 0x5cf18a3 instead pass count, remaining, remaining and
0x64c6440 to slot 0x64df570. The writer object's 24-byte location and
73-byte path match, with RELATIVE to 0x43870c for std/src/io/mod.rs
line 1881 column 36. Count greater than remaining selects the first
slice_index_fail branch. This is a synthetic contract violation control.
There is no evidence that a real descriptor returned an excessive count.

## Implementation and comparison

The installed core rlib supplies the two complete FDE candidates.
No rebuild of core is claimed. The writer object is built twice and
still differs in extent (201/243 and 184/372). Its location is compared
separately. This packet adds caller and data evidence to existing std
windows. All 11 emitted PC32/GOTPCREL fields use known target destination
minus field VA minus four. No masks or whole-link prediction.

| Start | Function | Raw equal | Placed equal |
|---|---|---:|---:|
| 0x16817e0 | slice_index_fail | 164/200 | 200/200 |
| 0x1689420 | unsigned integer Display | 258/266 | 266/266 |

Three format records (57, 40 and 55 bytes) match at 0x447d95, 0x43dd52
and 0x445a7f. Slot 0x64e0a98 selects the formatter. Its 200-byte table
at 0x46ea12 matches decimal pairs 00 through 99. Slots 0x64df6b8 and
0x64dfa00 resolve to 0x1680e80 and 0x167e9d0 respectively. The fixture
compares 30 messages against the first target record decoded into two
literals and two decimal holes, including decimal width changes and
isize::MAX. Five exact and five zero counts check adjacent outcomes.

## Results and limitations

No gate or registration requested. Existing dependency windows overlap.
No first-party credit, actual node execution or full writer match.
Next isolate the compiler context that retains the stack Result during
retry while promoting only the adapter's old error to a value argument.
