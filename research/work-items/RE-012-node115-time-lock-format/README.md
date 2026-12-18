# RE-012 #3927 | Which formatter handles a bad time-lock filename?

Component node-runtime. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 596161afa0 plus joint checker 43f1febf43. All addresses are ELF VAs
in the node. Follow up the [collector proof](../RE-001-node115-time-lock-files/PROOF.md)
and [error diagnostics](../RE-012-node115-startup-end-height-rebuild/diagnostics/README.md).
Scope ends at four immediate helpers and their referenced data.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, Rust/Cargo
1.95.0 (59807616e, LLVM 22.1.2). Use fresh paths from repository root.
The [joint build](../RE-012-node115-startup-end-height-rebuild/joint/README.md)
supplies the locked offline rlibs and MIT startup and base probe sources.
Cargo.lock SHA-256 `bef505e465f8e1b2db18fda819bf38aa9cd472f7c98f509784e0fce8fffb3096`.
No node, visor or probe execution. The final linker is true.

```sh
p=research/work-items/RE-012-node115-startup-end-height-rebuild/joint
q=research/work-items/RE-012-node115-time-lock-format
bash "$p/build.sh" work/clean28A controls
bash "$p/build.sh" work/clean28B
bash "$q/build.sh" work/clean28A work/lt28a
bash "$q/build.sh" work/clean28B work/lt28repeat
bash "$q/build.sh" work/clean28A work/lt28ia inspect
bash "$q/build.sh" work/clean28B work/lt28irepeat inspect
python3 -B "$q/compare.py" work/lt28a work/lt28repeat work/lt28ia work/lt28irepeat
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

[build.sh](build.sh) retains the independently written [collector](visor_time_lock.rs)
through a function pointer and keeps Vec::from_iter out of line with black_box.
The v0 node uses two codegen units and linker-plugin LTO. ThinLTO uses the
default inliner and phi-node-folding-threshold=0. The output path is remapped
to probe so that different directory lengths do not change caller metadata.
The fields of the external warning argument are a compilation hypothesis.
The opaque declaration intentionally has no implementation. The unused fields
warning is expected. [evidence.json](evidence.json) retains full code, symbols,
references, data, prior negative, FDE records and helper CFI. Add --write to
regenerate. [offline.log](offline.log) records the two-build replay.

## Observations

Each range below has exactly one overlapping FDE, with matching endpoints.
0x5961a30..0x5961e32 has 244 instructions. The format arguments point to the
first two helpers at displacement fields +0x25a and +0x270. At +0x27c the
template at 0x449f96 contains "skipping bad file ", a placeholder, ": ",
another placeholder and terminator. All 25 bytes agree. The wrapper at
+0x2a8 uses the two-byte template at 0x43b857. The call through 0x64e0b18
resolves to 0x150b310. Caller data at 0x64b6800 points to
node/src/visor_time_lock.rs, line 233 column 36. The cleanup call at
0x5961e25 precedes _Unwind_Resume.

| Target FDE, half-open | Rust candidate | Equal outside RELA | Equal after placement |
| --- | --- | ---: | ---: |
| 0x58621b0..0x58621c4 | String Display | 16 | 20 |
| 0x5616340..0x561636b | Display for &ParseIntError | 31 | 43 |
| 0x582a220..0x582a298 | Short of Arguments Display | 100 | 120 |
| 0x594f460..0x594f4ef | drop FilterMap over owned strings | 135 | 143 |

Each object is bounded by STT_FUNC and its entire text section. Eleven
four-byte PC32 or GOTPCREL fields have addend -4. Check each symbol role
and independently decode the target references. Place only those zero fields
using destination minus field VA minus four. No other masks. All 326 bytes
agree after placement, with equal decoded unwind rules and no helper LSDA.
Negative controls cover every single-byte position, each destination shifted
by one, both length boundaries per helper and each of five message pointers.
The Short writer has size 16 and alignment 8. Slots +24/+32/+40 point to
0x14cd3b0/0x57d66c0/0x57d6880. Their candidate methods are write_str,
write_char and write_fmt. The fallback bytes are "[...]".

## Inference and limits

[Harness census](../RE-002-node115-harness-rematch-01/census.json) record 593
already has the same 43 unplaced bytes for Debug of an unknown reference.
That candidate conflicts with the length data and names write_str. The new
Display candidate fits **all three references**. Its five u64 lengths match
0x92b490. All five pointers at 0x64ab940 agree with the independent table
at 0x6408150, and every pointed string matches the corresponding core
STT_OBJECT and length. The jump uses 0x64df720 to 0x167fa70, consistent
with Formatter::pad. Together with the integer parser and the argument
order this supports the concrete error type. It does not prove unique source
identity. Preserve the earlier foundation result. No new byte or gate credit.

The if-let collector is 1005 bytes / 246 instructions against 1026 / 244.
There are 16 object references versus 17 native references. The repeated
sdallocx run after the warning has three static fields versus four, including
a native GOT load into a register. No one-to-one pairing is claimed there.
The [inspect_err variant](inspect.rs) instead gives 1043 bytes / 249
instructions and all 17 static reference classes in order, including the
allocator load. The first two fields at +0xe1 and +0x106 coincide. The bcmp
field moves from +0x12d to +0x147, the error formatter from +0x270 to +0x280,
and the cleanup call field from +0x3f6 to +0x407. The same four helper
objects have identical unplaced code in both variants. Count each address
only once. Both probe caller locations differ from the captured one. Parent control flow, LSDA, the warning
ABI, complete indirect callees and transitive writer bodies remain open.
The first shifted reference follows two different suffix checks. The
target branches at +0xed and +0x10f converge on the length load at +0x11b,
followed by one subtraction at +0x11f. The inspect_err object branches at
+0xed to +0x130, with separate subtractions at +0x123 and +0x138. At +0x10a
the target compares a dword to one and the probe compares a byte to zero.
Decode these slices from the full retained bodies with the following command.

```sh
python3 - "$q/evidence.json" <<'PYTHON'
import json, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
r = json.load(open(sys.argv[1]))['inspect_err']
for k in ['native', 'source']:
    for ins in Cs(CS_ARCH_X86, CS_MODE_64).disasm(bytes.fromhex(r[k]), 0):
        if 0xed <= ins.address <= 0x145:
            print(k, hex(ins.address), ins.mnemonic, ins.op_str)
PYTHON
```

Next check whether the UTF-8 result branch can be reproduced together with
a single suffix check and determine which cleanup edges reach 0x594f460.
