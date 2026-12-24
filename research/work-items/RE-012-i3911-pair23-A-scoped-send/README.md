# RE-012 #3911 | Can all three rejected sends share the native success path?

Component `transport`, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `979e2fa219541d989738686f494d3d5c00d0d557`.
[Input digests](inputs.sha256) were checked against that revision.
Only static reads of the captured ELF and compiler outputs were used.

## Observation

The [metered sender comparison](../RE-012-i3911-metered-send/README.md)
reproduced the common success block but moved the discriminant carrier
first on rejection. The [split move](../RE-012-node115-m-transport-a/README.md)
moved the tail first but emitted two assignments of the success value.
[The new Rust projection](channel.rs) ends the lifetime of the staged
send result before rolling back the counter. This retains the tail-first
move and produces one success block in each of three complete functions.
Only the lexical scope changes the ownership sequence tested here.
The explicit error names follow the live crate.

| #115 ELF VA range | Message width | Live size | New size | Raw equal | Equal outside fields | LSDA bytes equal |
|---|---:|---:|---:|---:|---:|---:|
| 0x2ceda40..0x2cedc4d | 64 | 528 | 525 | 501 | 501/501 | 36 |
| 0x2cedc50..0x2ceddf8 | 176 | 424 | 424 | 380 | 380/380 | 40 |
| 0x2cedf60..0x2cee106 | 48 | 422 | 422 | 398 | 398/398 | 36 |

The shared blocks at 0x2cedbd6, 0x2cedd96 and 0x2cee0a6 each return
5 in AL. A wake through method +8 and its skip branch both reach this
return. The rejection checks compare the first word to 2^63 + 4, test
overflow of negation, or compare the first byte to 2, respectively.
On the non-niche paths the last store of the final payload copy writes
the carrier at offset zero. The message is released before the auxiliary
count is decremented. A drop that unwinds cannot cause the source to be
dropped again in the probe. The reserved niche values are compiler
representations. They were never constructed as Rust inputs.

The five checked direct calls are 0x2af93b6 from server.rs,
0x2af76e6 from execution_state.rs, and 0x2e0dbfa, 0x2e1b3dd and
0x2e1e913 from mempool.rs. [Raw records](records.json) include the
call bytes, relocated file locations, target bodies, all source fields
and their destinations, and the complete earlier candidates rebuilt as
controls. The checker uses coordinates from the metered sender packet
and decodes the native FDE start, size and LSDA reference again.

## Implementation and comparison

[The driver](build.sh) takes the MIT roots and transparent Stored
release wrapper from the split-move experiment. It uses the repository's
[message projections](../RE-008-node115-consensus-identity-batch-17/source/messages.rs)
and the [locked sender dependencies](../RE-012-i3911-a-frame-send/Cargo.lock).
Tokio 1.53.1 is built offline. The vendored tikv-jemallocator 0.6.0 and
prefixed tikv-jemalloc-sys 0.6.1 Rust bindings are compiled directly
as rlibs. The C allocator and final executable are never linked.
Rust 1.95.0 on Darwin arm64 cross-compiles to x86_64-unknown-linux-gnu.
The probe uses edition 2021, optimization level 3, overflow checks,
two codegen units, ThinLTO, LLVM inline threshold 275 and MemorySSA
check limit 2. The command-local RUSTC_BOOTSTRAP enables -Zno-link
to keep the cross-crate ThinLTO objects. A preliminary object-only
invocation omitted that cross-crate pass and left out-of-line send calls.

[Unmodified object bytes](rebuilt.hex) follow record order, one hex line
per complete STT_FUNC. Offsets in records.json count decoded bytes.
Two fresh builds agree. Zero of three bodies are raw identical, three
qualify after checking 23 four-byte R_X86_64_PLT32 or R_X86_64_GOTPCREL
call fields with addend -4, and zero are unmatched. There are 1,279
raw-equal bytes out of 1,371. No instructions are reordered or placed.
The checker omits trailing numeric .llvm suffixes from symbol names.
The runtime wake call stays unmasked. CFI matches after omitting the
FDE CIE, initial-address and LSDA references. All 112 bytes of the
three rebuilt exception tables match directly at their original VAs.

The lookup targets are 0x2cd0010, 0x2cd0390 and 0x2ccfc90. Both normal
and unwind releases bind respectively to 0x2c995f0, 0x2ca03a0 and
0x2c9b1b0. The comparison also resolves the memcpy, abort,
panic-in-cleanup and unwind-resume slots. The checker rejects a bit
flip at each unmasked byte, one redirect per native displacement
and a one-byte truncation per sender, 1,305 checks in total.

## Reproduce

From the repository root with the Linux Rust target installed, Python
3.12.14, Capstone 5.0.7 and pyelftools 0.33, run the following commands.
Each build needs its own new directory. [Offline output](offline.log)
shows the staged paths used for this proposal.

```sh
set -eu
p=research/work-items/RE-012-i3911-pair23-A-scoped-send
w=$(mktemp -d work/send-3911.XXXXXX)
shasum -a 256 -c "$p/inputs.sha256"
bash "$p/build.sh" "$w/first"
bash "$p/build.sh" "$w/second" repeat
python3 -B "$p/check.py" "$w/first" "$w/second"
rustfmt +1.95.0 --check --edition 2021 "$p/channel.rs"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Two Linux object builds and rejection checks](offline.log)
- Proof of change: [Recorded source and target comparisons](records.json), including live, unscoped and implicit-drop controls for each message.
- Runtime logs: [Offline checks and tool versions](offline.log). No captured or rebuilt executable ran.

## Limits

The split move is a bounded compiler experiment for the three layouts.
The source spelling, ownership type names, memory orders and original
compiler options are inferred. The live generic Sender remains unchanged.
This packet provides no runtime interleaving test, helper body identity,
dynamic wake target, linked placement, full transport denominator or
whole-ELF equivalence. No registry edit or gate change is requested.
The next question is whether the active safe generic implementation can
produce this same joint result without a layout-specific split.
