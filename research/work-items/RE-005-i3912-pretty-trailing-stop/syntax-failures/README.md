# RE-005 #3912 · trailingStop allocation and cleanup failures

Action-wire, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference cfe9369ce3af79bd7f6ca900889792e3fd1ab16e.
Static ELF VAs. The syntax-unwind packet stopped at the constructor's
two failure destinations. Which routes and diagnostics do they select?

## Reproduce

Use the two ordinary parent builds from ../syntax-unwind or build
from root with the locked offline cache, Linux x86-64 rustc 1.95.0,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. No ELF execution.

```sh
p=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$p/build.sh" work/i3912fresh
bash "$p/build.sh" work/i3912repeat
q=$p/syntax-failures
PYTHONPATH=work/esc-libs python3 -B "$q/replay.py" work/i3912fresh work/i3912repeat | diff -u "$q/offline.log" -
```

## Evidence

The linked calls corresponding to 0x46d4847 reach the syntax constructor
in both builds. Two branches leave the ordinary error return path.

* At 0x5c54858 the allocation failure passes 8 and 40. The wrappers
  0x141e251 and 0x5c827a0 swap arguments twice. At 0x5c9af00 both
  words are saved together and forwarded through 0x5c78370. The
  closure at 0x5c81140 reads the hook word at 0x64fffb8 in .bss.
  Nonzero skips the fallback load of 0x5c9ad9a. The indirect call
  at +36 passes the saved words in rdi and rsi. If it returns,
  0x5c9b050 calls 0x5c9fd70. No runtime hook value is assumed.
* At 0x5c54873 a panic during cleanup calls 0x1680cab. The 36 bytes
  at 0x46e9bd read “panic in a destructor during cleanup”. The wrapper
  at 0x1680e40 supplies flag 1 and core/src/panicking.rs 233:5.
  At 0x1680d00 the two flag bytes are zero and dl. The call to
  0x5c826c0 goes via 0x5c78380 to 0x5c812d0. LSDA 230a2f01
  maps [+35,+45) to +47. That pad calls 0x1680e23, selecting the
  38 bytes “panic in a function that cannot unwind” at 0x46e9ec.
  This time 0x1680c90 supplies flag 0 and 225:5 to the same formatter.
  This describes conditional control flow, without asserting a second
  panic occurs for a valid action.

## Implementation and comparison

The 13 complete FDE-bounded Rust bodies in offline.log agree across
two builds, 246/314 bytes raw against #115 and 314/314 after placement
of 13 GOTPCREL, three PLT32 and four PC32 signed fields (addend -4).
The log retains object and linked bytes, bindings and both locations.
CFI comparison omits CIE distance and initial PC, plus personality and
LSDA displacements for 0x1680d00. Its call-site data matches, but the
source FDE length is 32 versus 28 with four additional DW_CFA_nop bytes.
Replay requires that exact difference. The 39 single-bit controls cover
every field, function entry, hook branch and indirect call, both messages
and both locations.

Existing foundation comparisons cover these ranges. Associate syntax
+88 and +115 with node115-reserve-failure-141e251 and node115-std-1680cab.
No duplicate registration, independent layout, gate or ELF claim.
The four terminal bindings are outside the body comparison. Next check
the default hook at 0x5c9ad9a including its first versus repeated failure
diagnostics. The parent writer still differs at 0x46d4190.
