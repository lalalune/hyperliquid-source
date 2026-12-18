# RE-002 #3929 · Hyper Body switches at 0x464da4, 0x47ccb8 and 0x60440c

RR04, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `0191ba56e178feb180d1c5ad38a089168785c31a`.
Static data attribution to the Hyper fork. No code credit or gate claim.

## Evidence

Three open [event paths](../RE-002-i3929-elf-tracing-events/README.md)
use the same callsite 0x64f36a0 through GOT 0x64e0408. Its metadata
at 0x645ec98 points back to it and identifies hyper-fork
src/proto/h1/dispatch.rs line 335. Each caller has four adjacent
four-way indirect branches in read-only data. Each branch computes
base + sign_extend_i32(*(base + 4 * tag)). The base changes every
16 bytes. There are 48 relative offsets in 192 bytes, no dynamic
RELATIVE slots there, and 13 distinct destinations per FDE.

| FDE and length | .rodata range, end exclusive | Third table | AL store | Literal LEA | Dispatch |
| --- | --- | --- | --- | --- | --- |
| 0x14ddb10 + 17202 | 0x464da4..0x464de4 | 0x464dc4 | 0x14de7e7 | 0x14de807 | 0x14de89c |
| 0x16d05d0 + 10368 | 0x47ccb8..0x47ccf8 | 0x47ccd8 | 0x16d1189 | 0x16d11a3 | 0x16d1235 |
| 0x2b05410 + 17153 | 0x60440c..0x60444c | 0x60442c | 0x2b07c8d | 0x2b07cad | 0x2b07d3a |

For example the jump at 0x14de06e reaches 0x14de070 twice,
0x14de7d0 and 0x14de7e5. Tags 0 and 1 test the qword at +8
for zero. Tag 2 passes the address at +24 to 0x1799030 and reloads
the callsite via the GOT. Tag 3 clears EAX. All converge on a
byte store from AL before the 57-byte format template at 0x4457a2
and the call to 0x5d004c0. The literal encodes the question of
whether the user body has reached end of stream. The fourth
table branches directly on the result. The first two share
their fourth arm. Their individual variant operations remain inferred.

## Comparison

The locked patched Hyper 0.14.16 client produces two poll_catch
sections of 8248 and 8264 bytes with 16 PC32 table entries each.
Decode object destinations from the code symbol value plus the
addend minus the field offset within its four-entry table. Both
objects reproduce the alias pattern, ordered arm signatures,
all four indexed loads and the exact 57 template bytes, with no
template mask. Signatures compare the first two mnemonics per arm
or only the first for an unconditional jump. A scheduled R13 load
before the last indirect jump differs. The object calls through
the GOT name h2 RecvStream::is_end_stream, poll_write's callsite
and tracing_core dispatcher::get_default. The target calls
0x1799030 directly. Its [prior comparison](../../../docs/PROGRESS.md)
identifies OpaqueStreamRef::is_end_stream. Inlining of a wrapper
is plausible. The role of the first two discriminants separately,
exact generic types, stack layouts and link placement remain open.

All six whole-body pairings differ in extent. No table word equality
is claimed for unlinked PC32 slots. The control excludes an eight-entry
poll_catch section, checks that shifting a table by one word breaks
the tag alias, and rejects the first interior byte of the tag-0 target
as an instruction boundary. The [raw log](offline.log) retains every
table and load, four instructions of linear context per arm, the
dispatch tails, function sizes and hashes, and compiler addends.
Addresses are hex ELF VAs or object section offsets. Subtract 0x1000
for code file offsets. Read-only VAs equal file offsets.
This establishes the missing indirect edges. It does not independently
validate every stack word under the preceding event checker's rules.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
Cargo and rustc 1.95.0. Use two fresh directories or reuse the
[Value study](../RE-002-i3929-elf-tracing-value/README.md) builds.
The sibling scripts use the same licensed patched client, lock,
ThinLTO profile and saved objects. Both outputs agreed.

```sh
r=research/work-items/RE-002-i3929-elf-tracing
p=research/work-items/RE-002-i3929-elf-body-switches
for d in A B; do
    bash "$r-paths/build.sh" "fork10$d"
    bash "$r-value/build.sh" "fork10$d" "thin10$d"
    python3 -B "$p/check.py" "work/thin10$d" >"work/body10$d.log"
    cmp "$p/offline.log" "work/body10$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next compare the first two tables' stack slots at +8, +16 and +24
with the producer of the tag in each dispatcher.
