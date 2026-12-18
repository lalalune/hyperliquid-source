# RE-012 #3911 | Can the same delay payload call both numeric entry writers?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f69ed346ca with the ec56503b2d sequence and sibling [integer](../integer/)
build. All addresses are ELF VAs. Static comparison only. Neither captured
executables nor the linked report drivers are run.

## Observations

The drain at 0x47718a0 calls the frame at 0x47744e0. The frame calls
0x4776230 at 0x4774634. The collector selects 0x4771750 for one delay.
The payload calls 0x4777ad0 for n, then 0x47781a0 for both total and max
(displacements at +76, +118, +159). Both entry writers share the escape,
reserve and failure paths. The floating entry [0x47781a0, 0x4778320)
jumps to 0x4774eb0 at 0x477825a.

At 0x4774eb0 the sign bit is excluded from a comparison against
0x7ff0000000000000. The path for infinities and NaNs writes the four
bytes of null. The finite path calls through 0x64e13d0 at 0x4774f0e.
Its RELATIVE destination is 0x5d0e4c0, the f64 formatter in the
[zmij source link](../../RE-002-node115-zmij-source-link/). Its two
decimal calls both target 0x5d0eae0. The shared 17,152-byte table at
0x950b00 matches in full. This identifies the formatter more specifically
than the earlier ryu model in [peer JSON](../../transport-peer-json-115/).

## Experiment and evidence

The [Rust variant](build.py) wraps the two f64 fields in a transparent
Seconds type. The initial Serialize implementation delegates to f64. The wrapper
is a hypothesis about how to separate the call in this build. It does
not establish a historical source type. The same eight-unit report with
plain f64 produces a 610-byte entry and an 806-byte integer entry. With
Seconds, the two fields share a 384-byte entry and n uses the 492-byte
entry, all reached through the same 326-byte payload and 2,988-byte
sequence. The [checker](check.py) follows the 1,305-byte drain and the
actual compiler calls through the mismatched frame. It also follows
both versions of the mismatched value method into the formatter.

The initial value method was 226 bytes with a direct call into
zmij::write. Overriding only the locked zmij package to one codegen
unit puts the 945 bytes into the f64 implementation of
write_to_zmij_buffer. This restores the incoming GOTPCREL operand at
+96. The 230-byte caller now differs outside relocation fields only
at +11..22. The native writer load from [rsi] precedes both the f64
load from [rdi] and the move from xmm0 to rax. The direct delegation
does those two moves first. Using serialize_newtype_struct for Seconds
restores that order without changing the two field names or the
serializer's JSON representation of a newtype. This is a build
hypothesis. Other input structures could emit these instructions.

| ELF VA | FDE bytes | Raw equal | Equal outside fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x4777ad0 | 492 | 452 | 448/448 | 11 |
| 0x4779320 | 322 | 294 | 294/294 | 7 |
| 0x47781a0 | 384 | 351 | 348/348 | 9 |
| 0x4774eb0 | 230 | 214 | 214/214 | 4 |
| 0x5d0e4c0 | 945 | 871 | 841/841 | 26 |
| 0x5d0eae0 | 628 | 574 | 556/556 | 18 |

Of seven selected functions, six are relocation-qualified, zero raw
equal and one unmatched. The six cover 3,001 bytes. These are integration
checks of existing windows. No additional dependency, twin or transport
registration and no gate change. The [records](records.json) include
both bodies per row, unwind programs, edge bindings, the unmatched
frame and earlier control results.
Two report builds reproduce the comparison. Each mask covers exactly
four bytes from .rela.text (PC32, PLT32 or GOTPCREL). Offsets, kinds,
addends and destinations are checked, including symbol and section
references. The separate RE-002 object placements pin the expected
formatter destinations. Overflow paths match Rust or zmij file suffix,
line and column, allowing the vendor prefix to differ. The checker
compares the named panic and libc targets and rejects every one-position
low-bit flip and both one-byte extent changes per aligned row.

No aligned row has an LSDA. All six have equal CFI under the inherited
displacement handling. In the earlier multi-unit control the formatter
has four additional trailing DW_CFA_nop bytes and the decimal method
has four fewer. Both differences are still checked explicitly.

The [test harness](cases.rs) compiles the reconstructed report source
separately and runs only two in-memory serialization tests. The bit
patterns immediately below, at and above the observed threshold cover
both signs. It also checks a NaN with all mantissa bits set, negative
zero, the smallest positive subnormal and the maximum count. Exact
finite strings are locked-library controls. The binary comparison is
the evidence for the target, independent of these tests.

## Bringing the frame and numbers into one link

At seven report codegen units the newtype alone yields a 3,629-byte
frame. Keeping a second serializer for Vec<u64> addressable in the
numeric unit restores the frame's 791 bytes and the call at +341.
This is a compiler-context experiment. The extra serializer is never
called and does not imply a second vector in the payload. The source
path from the drain to the numeric fields is unchanged.

The seven-unit link now reproduces all ten rows below together, twice.
The frame, record and two drops use the [frame checks](../frame/check.py).
That replay previously stopped at a hardcoded 336-byte Chrono method.
It now accepts an explicit expected extent for the unmatched callee,
checks its FDE and keeps 336 as the default for the earlier experiments.
The comparator still checks the frame's complete relocation list, CFI,
exception table and corruption controls. The two drop instances are
distinct in this link. No earlier result is replaced.

| ELF VA | FDE bytes | Raw equal | Equal outside fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x47744e0 | 791 | 744 | 735/735 | 14 |
| 0x14c37f0 | 171 | 148 | 139/139 | 8 |
| 0x4775060 | 209 | 189 | 189/189 | 5 |
| 0x14c4d00 | 209 | 189 | 189/189 | 5 |
| 0x4777ad0 | 492 | 452 | 448/448 | 11 |
| 0x4779320 | 322 | 294 | 294/294 | 7 |
| 0x47781a0 | 384 | 352 | 348/348 | 9 |
| 0x4774eb0 | 230 | 216 | 214/214 | 4 |
| 0x5d0e4c0 | 945 | 868 | 841/841 | 26 |
| 0x5d0eae0 | 628 | 574 | 556/556 | 18 |

Across the ten rows, 4,026 of 4,381 bytes agree raw and all 3,953
bytes outside 107 compiler fields agree. With the timestamp included,
zero of eleven windows are raw equal, ten are relocation-qualified and
one is unmatched. These overlap the eight-unit results above.

The frame's +82 operand reaches a 326-byte Chrono method against
[0x4779470, 0x47795c0). Both normal return and unwind in #115 test
rdi and skip the error destructor when zero. Each test and branch
takes five bytes before the calls at 0x4779525 and 0x47795ad to
0x4779250. The rebuild instead calls a 211-byte Option<io::Error>
drop at fields +177 and +308. The zero test is inside that helper at
+8. The two caller-side checks account for the ten-byte length gap.
The checker retains both full timestamp bodies and the linked helper
under counts.timestamp_gap, with no alignment mask or credit.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
GNU objdump 2.42 and Python 3.12. Use the locked net-utils and allocator
dependencies as in [integer](../integer/build.py), including serde_json
1.0.152 and zmij 1.0.23. The report uses seven or eight codegen units and the
ThinLTO driver uses sixteen with --emit-relocs and overflow checks.

~~~sh
p=research/work-items/RE-012-i3911-writer-drain
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x47781a0 --stop-address=0x4778320 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4774eb0 --stop-address=0x4774f96 artifacts/node/115/hl-node
python3 -B "$p/lazy/build.py"
python3 -B "$p/seconds/build.py"
objdump -d -Mintel --start-address=0x4779470 --stop-address=0x47795c0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x57560 --stop-address=0x578e6 work/stamp-3911/split-counts-a/driver
python3 -B "$p/seconds/check.py" >work/drain-seconds.log
diff -u "$p/seconds/offline.log" work/drain-seconds.log
(cd "$p/seconds" && sha256sum -c MANIFEST.sha256)
~~~

## Open issues

The historical build graph, panic and libc implementations and final
ELF placement remain open. Next isolate the optional I/O error check
at both timestamp exits while keeping this frame and both numeric
entries in one link. The earlier [timestamp](../timestamp/) link
already matches that callee in a separate compilation context.
