# RE-012 #3927 | Startup exits at 0x595b1a0 and 0x595b520

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Can the end-height probe explain the release missed by
the earlier linear comparison and the UTF-8 fallback, including unwind?
Both parents remain unequal in extent. No gate or new window requested.

## Reproduce

From the repository root, Linux x86-64, rustc and Cargo 1.95.0,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. This reuses the
MIT probe and lockfile in the parent packet (source at 64667fec4e,
unchanged at 7aee63c887), including its reduced helpers and stand-in
Dirs initializer. The commands use fresh paths, offline locked
dependencies, the probe's ThinLTO release profile and a final-crate
LLVM phi folding threshold of zero. The linker is true, leaving
relocatable objects. Neither probe nor captured executable is run.

```sh
p=research/work-items/RE-012-node115-startup-end-height-rebuild/exits
bash "$p/build.sh" work/height27A
bash "$p/build.sh" work/height27B
python3 -B "$p/verify.py" work/height27A work/height27B
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`offline.log` gives the two-build result and controls. `comparison.json`
contains both raw parents, hashes, RELA fields, pairs, FDE bytes and decoded
rules, LSDA bytes (target through the type-table base), call-site classes
and helper comparisons. Offsets are decimal relative to entry, frame
record addresses are ELF VAs for #115 and section offsets in the objects.
The verifier reads each ET_REL FDE through the relocation to its exact
function section and checks the LSDA relocation at FDE+17. It uses
pyelftools' single-record parser on both sides. Target bounds agree with
the unique overlapping FDE in each case.

## Evidence

The caller at 0x2b41d3c uses slot 0x64e7720 to enter the scan. The
sample iterator calls the directory function at 0x543db64.

| #115 VA range | Target bytes | Earlier probe | Here | RELA fields | Calls | Nonzero pad pairs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [0x595b1a0,0x595b512) | 882 | 866 | 866 | 23/23 | 15 | 5 |
| [0x595b520,0x595bc3a) | 1818 | 1807 | 1809 | 40/40 | 29 | 6 |

**Scan.** The target at +0x91 loads RSI from [rsp+0x28] then sets
R15D to one. The object sets the tag first, then jumps to the shared
load at +0x27c. Following both inputs to that tail and exchanging the
zero-test successors pairs the missing release at +0xa6 with +0x28b,
slot 0x64df4a0, RELATIVE addend 0x635de30 (_rjem_sdallocx). The
target's call-site table sends this call to +0x2fa with action zero.
The object explicitly records zero landing and zero action. The
target range also covers the listing and collection calls. This
difference in table coverage does not establish that the allocator
can unwind. The two calls via [rax] remain dynamically dispatched.

**Directory.** The earlier select becomes a branch. The object copies
R15 to RCX and R14 to RSI before the +0x548 tag branch. The target
copies them at +0x564 after taking the branch or after UTF-8 failure.
The object repeats those moves on UTF-8 failure. On the fallthrough
path RSI is replaced before from_utf8, and both registers are replaced
after the call. Interpreting the copies as harmless assumes the return
slot and byte slice ABI with no extra RCX input. The target duplicates
the parser length test, the object shares it. All 29 paired calls agree
on action and landing class, distinguishing a missing row from an
explicit zero. The call through R12 at +0x386 follows the load at
+0x346 from the release slot.

**Comparison limits.** `walk.py` follows local jumps and paired cleanup
pads, skips NOPs and permits JE/JNE inversion with swapped successors.
It handles the two move sequences above explicitly. Other nonbranch
instructions require identical encoding except four-byte PC-relative
fields checked against the compiler relocation and #115 destination.
Resume and panic-in-cleanup calls end their paths. The 194 and 392
pairs include shared tails. CFA and saved-register rules agree at each
pair. The pairing gives no aligned-byte or whole-program credit.
The three node/src/startup.rs Locations keep the path but differ in
line and column (364:19 vs 11:27, 376:21 vs 17:21, 384:19 vs 25:17).

## Same-build helpers and controls

Twelve already registered helpers reproduce 2818/2818 bytes outside 42
RELA fields and 2986/2986 after placement. Each field is a signed
four-byte PC-relative relocation with addend -4. The check follows
the parent symbols before removing their Rust disambiguators. For the
two Once slots the earlier table reader supplies shortened names, so
the check requires a unique name and extent. It validates the 0x64b66f8
header and slot order even though the callback and shim compile alike.

- Once shim and callback at 0x5944f60 and 0x5940470
- Display at 0x58621b0, 0x5616320 and 0x4f0df50, Short at 0x582a220
- Vector drop at 0x5958cb0, conversion at 0x4ece7b0
- Tree traversal and drops at 0x5152d00, 0x51ded00, 0x524ebc0 and 0x5251590

Each conditional was inverted separately on both sides (140 rejections).
Each target displacement was changed once (63 rejections), as was each
helper byte (2986 rejections, including zero placeholders). Removing a
landing and changing the entry CFA rule each fail on both parents.

The checks bind the observed slots and literal data. They leave actual
initializer semantics, Write method bodies behind 0x64b0ec0, full CIE
and personality equivalence, other transitive callees and the component
denominator open. Next isolate when the scan error exit is merged into
the normal release during optimization and compare the resulting LSDA.
