# RE-005 #3912 · Does pct retain the string through value growth?

Action-wire, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference bd827f43916b5e2d32c3366732528dc03f21d784.
Static ELF VAs in the writer called at 0x36b1558. No captured execution.

## Evidence

The previous pct-transfer analysis stopped at the key escape capacity
branch. This check takes its flags, length, serializer and payload as
entry conditions. Offsets are decimal from 0x46d4190, FDE end 0x46d4bfb.
After the closing key quote, +1176 branches unsigned below or equal to
one byte remaining. The +2341 block requests two bytes even with one
spare. The single little-endian word 0x203a at +1186 emits colon then
space. The loads at +1200 and +1204 take the value from payload +0x10
and +0x18. At +1208 the writer reloads the Vec through the serializer.

If full at +1219, +2374 saves size in rbx and +2396 saves the string
pointer in r14 before calling 0x43bd910 at +2402. The return recovers
rdx and rsi and reloads length before the opening quote. Both paths
pass the original slice to 0x46708b0 at +1243. The final quote uses
post-escape length and buffer and precedes the byte-one store to
serializer +0x20. The two growth blocks at +2308 and +2422 cover the
closing quotes independently.

## Reproduction and comparison

Use the parent driver.rs and locked offline ThinLTO profile from
../asset-decimal, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone
5.0.7 and pyelftools 0.33. From root, with fresh output names for
the build steps or reuse the two builds as in this run, execute

```sh
d=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$d/build.sh" work/i3912fresh
CARGO_TARGET_DIR=$PWD/work/i3912fresh/deps bash "$d/build.sh" work/i3912repeat
export PYTHONPATH=work/esc-libs
for part in pct-transfer pct-value; do
  python3 -B "$d/$part/replay.py" work/i3912fresh work/i3912repeat | diff -u "$d/$part/offline.log" -
done
```

The linked builds agree. For diagnostic alignment, [1145,1280) maps
to Rust offsets three earlier, [2308,2455) to three later. Raw counts
128/135 and 127/147 include all differing branch and call displacements.
No masks. The log records every compared instruction, raw differences,
FDEs, hashes and 22 rejected one-bit changes. Parent checks resolve the
calls, local edges and references. No new registration or gate.

The static interpreter checks 66/66 instructions across 48 cases per
image. Initial length 17, spare 0 through 5, reserve slack 0 or 4,
escaped growth 0 or 9 and final slack 0 or 1 are synthetic helper
contracts. Moving buffers and clearing volatile registers test stale
uses. Feasibility of every allocation history, actual escaped text,
allocation errors, unwind and whole-writer identity remain open.
Next trace the closing depth decrement through the LF and brace
reserve paths and verify the restoration of r13 and r14.
