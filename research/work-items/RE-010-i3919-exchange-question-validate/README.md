# RE-010 #3919 | Which fallback outcomes pass question validation?

Exchange caller evidence for the outcome tracker in Linux x86-64
node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline dce6a79d39. Independent MIT Rust probe using the same local
dependencies as [question application](../RE-010-i3919-exchange-question-apply/README.md).
One relocation-qualified validation body. The shared tracker also
appears in risk inventories. No ownership registration or gate request.

## Evidence

All coordinates are ELF VAs with exclusive ends. The FDE at 0x1243018
covers 0x3c08a60..0x3c08cfe. The full .text scan for FF 15 and FF 25
references to slot 0x64e7df8 finds three calls, at 0x2c5d14a,
0x55d6b06 and 0x55d6db6. R_X86_64_RELATIVE resolves the slot to
0x3c08a60. The three enclosing functions all next call the application
function through 0x64e7e00 on success. See comparison.json for caller
extents and contexts, and the application packet for the second calls.
The scan cannot exclude register-indirect references.

The third argument is used as a 64-bit key. In particular, the Address
reference in the [two upper wrapper probes](../RE-010-node115-exchange-register-question/README.md)
does not establish an address type. At 0x3c08bb1 the callee compares
RDX directly with the key at entry +8. On success it stores the same
value at return +0x38 and +0x78. Its role as the fallback outcome is
inferred from the error string, side calls and subsequent insertion.

| Decision in execution order | Observed rejection |
| --- | --- |
| 0x3c08a80, tracker +0x168 above 999999 unsigned | 0x7bb293, question limit exceeded |
| 0x3c08a9e, limit +0x1b0 at or below length +0x108 | 0x7bb275, active question limit exceeded |
| Next ID already in the map at +0xd8 | 0x456be0, invalid question |
| Fallback key already in the map at +0x48 | 0x7bb25d, invalid fallback outcome |
| 0x3c08c1e and 0x3c08c59, side 0 then 1 | First failed lookup gives 8, first successful nonzero value gives 9 |

Each text error has tag 0x191 at output +16. The final two errors
have tag 0x193 and a byte at +18. The first failing side stops the
sequence. Both successful zero results are required. The error path
sets the outer tag to 1, then conditionally frees the two strings.
Successful preparation moves the strings from the 48-byte input, sets
two empty tree states, writes the next ID at +0x70 and sets outer tag
0. No tracker mutation occurs here. Map and tree types, unexercised
variants, names and exact upstream versions remain inferences.

Both map checks skip empty maps and compare single entries directly.
For longer maps, distinct compiled IndexMapCore lookups at 0x3ed2b10
and 0x3ed2180 each place all 244 bytes with eight fields. Swapping
them would fail at offsets 122–124 and 130–131. The first scales the
index by 120 and reads key +112 at 0x3ed2b8f. The second scales by
24 and reads key +8 at 0x3ed21ff. Their panic locations and GOT
destinations are bound by address only. Request cleanup at 0x3d102b0
places 48 bytes including two sized frees through 0x64df4a0. These
already registered helpers receive no new credit.

## Implementation and comparison

The Rust model uses a Request wrapping a string pair, separate map
types, a common limit error branch and an ordered two-element loop.
The extra exports keep destructor, lookup and map uses visible to LLVM.
The side call is represented by a local forwarding function with an
unresolved external dependency. It models the ABI only. No probe is run.

Two clean builds agree. validate.bin holds the unplaced STT_FUNC.
Exactly one equal-length FDE agrees outside the actual 14 four-byte
object relocations. Of 670 bytes, 619 agree raw, 614/614 agree outside
fields and 670 agree after binding observed destinations. Every addend
is -4. PC32 at +0x2c, +0x80, +0x95 and +0x160 references strings
checked in both ELFs. GOTPCREL at +0xc3 and +0xd8 references sized
free. PLT32 at +0x115, +0x127, +0x18e, +0x19e, +0x1bf, +0x1fa,
+0x292 and +0x29a references the two hash/lookup pairs, side checks,
request cleanup and unwind resume. comparison.json retains both bodies,
symbols, placements, helpers and controls. The placed CIE agrees.
The object FDE has four extra trailing zero bytes and a different
length word. The 24-byte LSDA at 0x2f7838 agrees including padding.

The verifier rejects a bit flip at every byte, shortening, extending,
symbol replacement and addend changes. Allowing ID 1000000 changes only
offset 35 in the body. The active limit rejects equality via JBE.
The default cold inlining build also reproduces the validator, contrary
to the initial hypothesis that the cold threshold was necessary.
A separate exploratory build without the outer Request wrapper emitted
687 bytes and split cleanup into two String drops.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, cargo 1.95.0 and rustc 1.95.0 (59807616e, LLVM 22.1.2).

```sh
p=research/work-items/RE-010-i3919-exchange-question-validate
python3 "$p/verify.py" >work/question-validation.log
cmp "$p/offline.log" work/question-validation.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c08a60 --stop-address=0x3c08cfe artifacts/node/115/hl-node
```

The verifier runs cargo +1.95.0 rustc -j 4 --quiet --release --offline
--locked --manifest-path probe/Cargo.toml -p exch --lib --target-dir
TEMP -- -Csave-temps -Cllvm-args=-inline-cold-callsite-threshold=0
using absolute paths and RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all".
The default build omits the LLVM override. Temporary directories are
under work/. The original archive was made with --save.

## Results and limitations

One selected body, zero raw-equal, one relocation-qualified, zero
unmatched in this denominator. The two hash symbols have identical
355-byte bodies against 371 bytes at 0x47172c0. Their folding is
unproven. The six-byte side forwarder differs from 850 bytes at
0x3bf2880. No whole-ELF, vtable, source identity, or runtime claim.
Next reconstruct the two balance lookups and checked subtraction in
0x3bf2880 and trace their error mapping back through both side calls.
