# RE-004 #3908 · Direct valuation call in the compiled dust selector

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assets candidate 0x38d9ee0..0x38da9e0 (exclusive). Base
3a2ab957b183a2955a8848616ff36a956d078d9c and fetched main
8bf9867cbffe32a5f335b85e251438a00fc1a71a have identical probe inputs.
The earlier RE-004-i3908-115-38d9ee0 interval result left the call form open.

## Observation

Changing only rustc's relocation model from PIC to PIE in a single-unit
selector build produces a direct call to the **defined public value symbol**.
The 297-byte callee stays byte-identical between builds and agrees with
0x434f660 on all 281 bytes outside four relocation fields. This isolates a
way to retain the four-argument call and its callee together. It does not
identify the original compiler flags or explain every ThinLTO decision.

| Body | Value call offset | Encoding before displacement | Local equality | Same-offset body equality |
|---|---|---|---|---|
| Target | +0x614 | e8 | 70/70 | 2816 bytes |
| Retained 10-unit | +0x5fd | ff 15 | 63/71 | 149/2700 |
| Single-unit PIC | +0x5cd | ff 15 | 64/71 | 144/2415 |
| Single-unit PIE | +0x5cd | e8 | 65/70 | 141/2415 |

The local comparison starts at the first price zero test (0x38da4b9).
Compare 59 bytes before the call, the opcode taking the longer width
for each pair, then ten bytes following the displacement through the
second rejection branch. Only the four displacement bytes are excluded.
Both rejection branches share a destination within each body. The PIE
mismatches are the two branch distances, two bytes selecting rbp instead
of r15 for the token argument, and the metadata stack offset. The amount
spill at rsp+0x20 agrees in both probes versus rsp+0x28 in the retained
body. Its improvement cannot be attributed to PIE.

The PIE field at +0x5ce is R_X86_64_PLT32 with addend -4. PIC has
R_X86_64_GOTPCREL at +0x5cf. Assuming direct resolution at the native
instruction PC, S+A-P gives e8 67 51 a7 00 at 0x38da4f4. The same change
also gives a direct L1Map::insert call at +0x784 versus native +0x927
(0x38da807 to 0x3ce4890). Its compiled callee is 7018 bytes versus 270,
so only the call form agrees. Both conditional encodings fail if the
destination shifts one byte. No code is patched into the implementation.

## Offline replay

From the repository root with rustup 1.95.0 (LLVM 22.1.2, Linux x86-64
target installed), Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7.
Tested on aarch64-apple-darwin. No node, build script from a dependency,
or generated object is executed.

```sh
set -eu
P=research/work-items/RE-004-i3908-compiled-38d9ee0-115
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
T=$(mktemp -d)
bash "$P/build.sh" "$T/build"
python3 -I "$P/check.py" "$T/build" pic > "$T/baseline.log"
python3 -I "$P/check.py" "$T/build" pie > "$T/new.log"
diff -u "$P/baseline.log" "$T/baseline.log"
diff -u "$P/new.log" "$T/new.log"
```

build.sh extracts the complete MIT Dust::filter and select from
research/work-items/RE-004-i3908-spot-dust-caller/harness/lib.rs,
omitting the Rayon collection layer. It uses the same map, scaled product,
calendar, cadence and vendored numeric and date sources. Both probes keep
insert out of line as observed at 0x38da807 and inline deadline to expose
time arithmetic. Metadata alone lacked optimized MIR for Chrono. Emitting
unoptimized LLVM bitcode alongside metadata supplied it. The prior ten-unit
control reads the hashed negative.bin slice and proof.json relocation list.
That list alone cannot identify its referenced symbol.

Two clean builds reproduced both logs. Separate one-bit corruptions of
the PIE selector at +0x5cd and value at +0x38 failed the opcode and helper
checks respectively. To repeat, XOR 1 at the named function section's
sh_offset plus the indicated offset in separate copies of pie.o and run
check.py on each copy's directory with mode pie.

## Limits

Whole-body counts compare the common prefix by offset excluding only
four-byte object fields of types PC32, PLT32 and GOTPCREL listed in the
logs. The retained extent is 2829. Both fresh bodies are 2527 bytes,
289 short, first differing at +0xd. PIE loses three same-offset equal
bytes versus PIC. There is no full-body improvement claim. The helper's
two location records and two panic references remain unresolved as linked
data even though the native slot is common. Other helpers, unwind,
placement, full behavior and whole-ELF equivalence remain open. No window
credit, registry changes or gate changes. Assets identity remains false.
