# RE-005 #3912 · syntax failure backtrace selection and lookup ABI

Action-wire, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working and reference commit 29454400d59de05eacd7aeb318b6c7a71d7b9202.
The syntax-hook comparison stopped at the four-way jump. Which values
select each diagnostic and does this writer build reproduce the lookup ABI?

## Reproduce

From root, use the two ordinary builds from ../syntax-hook or rebuild
with the same locked offline cache. Linux x86-64 rustc 1.95.0 59807616e,
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, GNU objdump 2.42.
No ELF execution or environment lookup. The key comes from code bytes.

```sh
p=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$p/build.sh" work/i3912fresh
bash "$p/build.sh" work/i3912repeat
q=$p/syntax-style
PYTHONPATH=work/esc-libs python3 -B "$q/compare.py" work/i3912fresh work/i3912repeat | diff -u "$q/offline.log" -
bash "$q/retain.sh" work/i3912fresh keep -Clink-dead-code=yes | diff -u "$q/retain.log" -
```

## Evidence

ELF VAs. The first allocation failure in the default hook reached
from the syntax path calls through 0x64ec928 at 0x5c9ae2b.
The selector FDE covers [0x5c9af30,0x5c9b02c). Its low return byte
indexes the hook table at 0x948708. Offsets below are decimal.

* The byte at 0x64fffc0 minus one, modulo 256, returns directly
  when below three. Otherwise overlapping stores at +54, +71 and
  +78 construct RUST_BACKTRACE with a trailing zero.
* At +101 the first result word selects the next branch. A value
  of 2^63 + 1 calls 0x5c74b90 on the following word. Both this
  case and 2^63 propose cache 3 and index 2 (hint). The names
  error and missing are inferred from the Rust bindings and branches.
* For ordinary results, exact one-byte 0 (ASCII 0x30) also proposes
  3 and 2. Exact four-byte full proposes 2 and 1 (formatter byte 1).
  Other lengths and values propose 1 and 0 (formatter byte 0).
  Nonzero capacity reaches 0x635de30 through slot 0x64df4a0.
* At +195 locked cmpxchg publishes only against zero. On failure
  observed bytes 1 through 3 give indices 0 through 2 via packed
  0x02010003. Values 4 through 255 select 3 (release without output).
  These are static projections over all byte values. No claim that
  out-of-range states occur or that a race was executed.

## Implementation and comparison

offline.log records both builds, FDEs, object, raw and placed code.
One selector, 236/252 raw and 251/252 after two PC32, two PLT32
and one GOTPCREL placement (addends -4). CIE and FDE agree excluding
CIE distance and starting PC. No LSDA. All 27 mutations rejected.
The expected residual is required by replay. This is an unmatched body.

At +91 the ModRM differs (build b5, target 95). The key address
goes to rsi versus rdx. At the corresponding helper +11 the build
uses 4989f6 and #115 uses 4989d6 to capture that argument in r14.
Both move r14 to rdi at +58 before the verified GLOB_DAT getenv
call at +61. Helper extents are 306 versus 303, with no aligned score.
Retaining dead code still selects rsi (retain.log).

Separately, replay rehashes the registered foundation Rust bodies
node115-thinlto-5c9af30 and node115-thinlto-5c81950 and verifies
their paired rdx convention. They agree on 238/252 and 279/303 raw
bytes and all bytes outside the recorded fields listed in offline.log.
These separate comparisons cannot substitute for the linked writer.

## Results and limitations

Associate the existing hook +145 edge with those foundation records.
No duplicate registration or gate. Helper internals, original optimizer
choices and integration remain unresolved. Next isolate whether a second
cross-unit caller preserves the lookup argument position. The original
writer at 0x46d4190 remains unmatched.
