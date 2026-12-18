# RE-004 #3913 · Fee schedule destination field

Component fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e581b217f3. What does the previously registered FeeScheduleLite
serializer at 0x5496d10 pass to 0x5671f40? One vendored-crates
comparison for a specialized serde_json field helper. No gate request.

## Evidence

ELF virtual addresses. The .text E8 scan finds one enclosing caller.
The Capstone pass decodes both complete FDEs. At 0x5496e4d, bytes
`488db398000000488d7c2408` pass rbx+0x98 in rsi and rsp+8 in rdi.
The call at 0x5496e59 reaches 0x5671f40..0x5672030 (FDE 0xf8c400).
The caller name follows node115-fp-ser4-fees-5496d10. Indirect users
remain outside the scan.

* The normal path loads 11 bytes at 0x928fbe for the key
  `destination`. It calls 0x510d230 at 0x5671f64 and tests the
  compound tag again. The separator is 3a 20 at 0x5671f92.
* At 0x5671fa0 three overlapping stores clear 42 stack bytes. The call
  at 0x5671fc4 passes the stack slice, the caller's pointer with length
  20 and the serializer. Only a zero result sets byte +32 to one.
  The 42/20 widths and the previously compared hex writer at 0x4e1c140
  (node115-re008-hex-4e1c140) support a fixed-width address.
* Nonzero entry tag goes to 0x5671fdf and Error::syntax. The later
  panic edge uses the unreachable-code message and a Location in
  serde_json/src/ser.rs. The verifier checks the suffix and line/column,
  separately from the differing source paths.

## Implementation and comparison

[destination.rs](destination.rs) is a Rust field probe. The second
field keeps key serialization shared. It is a test input only. The
one-field probe inlined the key writer and grew to 527 bytes. Exposing
the raw and reserve function pointers keeps their argument lists, and
propagating UTF-8 errors preserves the fallible value edge. Unwrapping
that conversion in an earlier multi-field probe left only 227 bytes.
This does not identify the original error implementation.

Two builds using the locked TokenInfo harness dependencies serde 1.0.229
and serde_json 1.0.154, rustc 1.95.0, LLVM 22.1.2, one CGU, ThinLTO,
overflow checks, inline threshold 100 and cold import multiplier zero.
[Raw object](bodies.bin), [ELF records](census.json) and
[bindings](offline.log). Both give 212/240 raw bytes equal. Three
PLT32 calls, three PC32 constants and two GOTPCREL references have
addend -4. Fixed placement yields all 240 bytes. CIE and FDE programs
agree outside the CIE pointer and initial PC. The check rejects every
low-bit change and also rejects capitalizing the key despite identical
code. [Test log](build.log) covers repeated bytes 00, 01, 0f, 10, 80 and
ff in the independent writer. No captured program runs.

## Reproduce

At repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7
and the locked dependencies cached.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-destination
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

The three direct callees give 397/331/127 bytes against 520/260/142
for key, raw and reserve. No helper or twin credit. The bindings are
observed targets. Linker placement, LSDA, whole data, vtables and the
full fee schedule remain open. Next compare the caller's other field
pointers with the map and rate serializers in the same build.
