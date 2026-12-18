# RE-010 #3919 | Which event crosses the outcome registration boundary?

Exchange allocation, rust-alloc and rust-core dependencies. Static Linux
x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 8b70242328479d0e34542a870139a0927973baf0. MIT Rust probe.
Three relocation-qualified dependency functions. No gate requested.

## Evidence

ELF VAs with exclusive ends. The full .text E8/E9 scan finds one direct
call into 0x241b120..0x241b1d2 from 0x2c5d4b0 at 0x2c5e288. The caller
copies 144 bytes at 0x2c5e229, adds a word at 0x2c5e258 and supplies
range 0..1. The destination vector starts empty, with dangling pointer
8. At 0x2c5e2ba the caller hands the result to 0x241a3c0. The
[registration path](../RE-010-node115-outcome-handlers/README.md)
explains the component attribution. The callee is consistent with
Vec::extend over a mapped single-element array.

* 0x241b143 checks available capacity against end minus start.
  Insufficient capacity calls 0x231e050 with alignment 8 and size
  0x2c8. Equal endpoints skip the write. The nonempty case at
  0x241b158 computes length times 712, writes tag 7, copies 152 bytes
  from iterator +16 into record +8, then increments the length.
* The reserve landing pad at 0x241b1af retains the original endpoints
  and calls 0x239dc90..0x239dd07 at 0x241b1bf. The only other direct
  callers found are 0x2c21ec0 at 0x2c22709 and 0x2c5d0f0 at 0x2c5d488.
  Both pass 0..1 during unwinding. The question path 0x2c5fa80 calls
  those two functions at 0x2c60471 and 0x2c60434 respectively. It is
  0x2c5d0f0 that writes the same tag 7 inline at 0x2c5d3d7, then
  calls 0x241a3c0 at 0x2c5d45c. The census pins the caller FDEs and
  byte contexts. Indirect references remain possible.
* 0x239dc90 returns immediately for zero remaining elements. Otherwise
  start scales by 152. The loop advances before calling 0x24388c0.
  The second call at 0x239dcef handles the remainder after a panic.
  Another panic in cleanup calls through 0x64df4c0.

* The destructor at 0x24388c0..0x24389ae decodes a niche from the
  leading word. Nonnegative words select case zero. Negative words
  add 0x8000000000000001 modulo 2^64. Case two (0x8000000000000001)
  tests capacities at +8 and +32 and drops trees at +64 and +88.
  If the first tree drop unwinds at 0x2438979, the cleanup still
  drops the second at 0x243899b. Case zero tests capacities at +0,
  +32, +64 and +88. Each nonzero capacity uses the adjacent pointer
  and calls through 0x64df4a0. Other decoded values return directly.
  Direct calls at 0x241a399 and 0x241b077 and tail jumps at 0x242943a,
  0x242a246 and 0x242b7a6 also reach this body. All seven sites and
  their enclosing FDEs are saved in census.json.

## Implementation and comparison

The 152-byte payload, singleton iterator, 712-byte record and tag are
supported by the code. The enum names, unobserved variants and tree
types are layout hypotheses. The generic append boundary keeps the
mapped iterator intact. Passing the unmapped iterator into the probe
boundary required an extra copy and gave 209 bytes. Automatic drop glue produces 239 bytes and tests zero
first. The probe uses an explicit Drop match on the active variant,
with ManuallyDrop to prevent a second drop. This reproduces the
case-two test first and the target extent. The automatic-drop build
is retained as a negative control. The original source form is unknown.
The allocator and BTreeMap bodies, reserve helper, full callers and
downstream record handler are outside the claim.

| Start | Raw | Outside fields | Placed | Object / node FDE | LSDA |
| --- | --- | --- | --- | --- | --- |
| 0x241b120 | 158/178 | 158/158 | 178/178 | 72 / 68 | 32 |
| 0x239dc90 | 105/119 | 103/103 | 119/119 | 64 / 64 | 24 |
| 0x24388c0 | 197/238 | 194/194 | 238/238 | 72 / 72 | 36 |

Two clean builds agree. All three STT_FUNC sizes equal the target
FDE extents. No raw-equal functions. The 20 compiler relocation
fields are four bytes with addend -4. PLT32 destinations and GOTPCREL
slots are target-derived. The checker binds the actual partial drop and
destructor symbols across objects, the memcpy GLOB_DAT slot 0x64df508,
the deallocator slot 0x64df4a0 to 0x635de30 and the panic and personality
relative relocations. The three tree edges use one compiler symbol.
There are no vtable or constant pool references in these bodies.
Placed CIEs and exception tables agree. The append object FDE has
four extra trailing zeros and a different length word. Both cleanup
FDEs match after placement. No whole-ELF identity claim.

The append and partial drop each match only one equal-length FDE
outside relocation fields. Six match the destructor. The checker
decodes all 11 destinations for each. Three others (0x25fa290,
0x27815f0, 0x2dfdc40) have the same bindings. Two (0x51c4bc0,
0x5a51250) call 0x5242f10 in all three tree positions instead of
0x24722c0. Only 0x24388c0 has the pinned partial-drop edges and
only that copy is submitted.

Controls reject a bit flip at each byte, both extent changes, changed
symbols, wrong addends and shifted unwind references. Changing tag 7
to 8 in Rust changes exactly byte 67 in append. The source and target
bodies, unplaced and placed unwind records, references and negative
compile are retained in bodies.bin and census.json.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0 (59807616e,
LLVM 22.1.2). The checker uses locked offline release builds with
ThinLTO, 16 CGUs, opt-level 3, overflow checks, save-temps and unresolved
allocator symbols for static object inspection. No runtime execution.

    p=research/work-items/RE-010-i3919-exchange-event-append
    python3 "$p/census.py" >work/event-append.log
    cmp "$p/offline.log" work/event-append.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x2c5e214 --stop-address=0x2c5e2bf artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x2c5d3bb --stop-address=0x2c5d4ae artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x24388c0 --stop-address=0x24389ae artifacts/node/115/hl-node

Next resolve the inline event construction in 0x2c5d0f0.
