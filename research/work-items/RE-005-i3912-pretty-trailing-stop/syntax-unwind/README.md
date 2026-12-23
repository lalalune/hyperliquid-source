# RE-005 #3912 · trailingStop syntax error and cleanup

Action-wire, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference cc7652c8d1880e66fe2262ded09e27b99f261b15.
The parent left the syntax constructor's exception data open. Does the
actual linked writer reach matching cleanup code and landing pads?

## Reproduce

From repository root with the parent locked offline cache, rustc 1.95.0,
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Reuse the two existing
builds or create them in fresh directories. Neither ELF is executed.

```sh
p=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$p/build.sh" work/i3912fresh
bash "$p/build.sh" work/i3912repeat
q=$p/syntax-unwind
PYTHONPATH=work/esc-libs python3 -B "$q/replay.py" work/i3912fresh work/i3912repeat | diff -u "$q/offline.log" -
```

## Evidence

ELF VAs. After excluding tag 2, the low-bit test at 0x46d41ed sends
tag 1 to 0x46d4835 before asset access. The caller sets code 10 and
zero line and column, calls through 0x64e0b08 at 0x46d4847 and returns
rax unchanged. This is the parent's invalid_raw_value path, excluded
for the normal Map state in ../key-state. Only the discriminant is
initialized here. Do not interpret the remaining payload as live data.

At [0x5c54800,0x5c54879) the constructor copies the 24-byte code,
appends both coordinates and requests 40 bytes via 0x6355830.
Null reaches the alignment 8, size 40 failure call via 0x141e251.
The LSDA call-site bytes 4e106000 route an unwind in [+78,+94)
to +96, which saves the exception and drops the stack copy.
63087301 routes [+99,+107) to +115 (panic in cleanup via 0x1680cab).
6b0e0000 has no landing pad. Both resume edges resolve to
_Unwind_Resume via PLT 0x63f0a50 and JUMP_SLOT 0x64ee178.

At [0x5c548e0,0x5c549cf) only tags zero and one enter payload disposal.
Code 10 takes the return at +70 without freeing payload. For a boxed
I/O payload the indirect destructor call is covered by 5c05a80100,
[+92,+97) to +168. The remaining 618e010000 covers [+97,+239)
without a landing pad. All four deallocation references use 0x635de30.
These are static routes conditional on unwinding, without a claim
that allocation failure actually unwinds.

## Implementation and comparison

The two parent Rust builds agree on both linked bodies, object bytes,
RELA and compared exception metadata. Raw linked matches are 108/121
and 224/239. All 360 bytes match after placing ten object disp32 fields
(GOTPCREL or PLT32, addend -4) using the logged destinations. The log
retains raw CIE, FDE and LSDA bytes including adjacent padding on the
first table. CIE personality displacement, FDE CIE distance, start PC
and LSDA displacement are excluded from metadata equality. Eighteen
single-bit controls cover opcodes, all references, table and CFI edits.
Associate 0x46d4847 with node115-thinlto-5c54800 and its +102 call
with node115-thinlto-5c548e0. No duplicate credit or gate. Personality
identity, vtables, independent placement, writer and ELF remain open.
Next compare the allocation failure and double panic destinations.
