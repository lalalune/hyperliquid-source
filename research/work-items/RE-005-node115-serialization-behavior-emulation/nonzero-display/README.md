# RE-005 #3907 · How does a zero integer reach Display?

Serialization, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on revision 58ecd3300e906f6d46272db018b3601db248243f.

## Reproduce

From repository root with Bash, Python 3.12.3, Capstone 5.0.7 and
Rust/Cargo 1.95.0. Only local probe builds execute. The interpreter
reads the ELF as data. Addresses below are ELF VAs.

    p=research/work-items/RE-005-node115-serialization-behavior-emulation/nonzero-display
    bash "$p/check.sh" >work/nonzero.log && cmp work/nonzero.log "$p/offline.log"
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --target-dir work/i3907/test
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: The parent stops Display at fmt::write and hooks
DebugStruct::field. This replay follows both through to a synthetic
writer. The LEA at 0x1609a80 selects 0x16087a0 and 0x1609a9f calls
0x1680500 through 0x64df6f0 with template 0x43b857. Alternate
Display still makes six compact writes. Pretty Debug makes eight.
Jump entry 0x46a87c dispatches to 0x1608902, which increments the
error pointer, spills it to rsp+32 and passes the spill address.
The shared call at 0x1608d5d uses table 0x6403208 slot +24 to
read the indirect tag through 0x1609930.

Runtime logs: [offline.log](offline.log) retains versions, hashes,
all matching traces, dispatch bytes, resolved slots, full FDE hashes
and visited instructions. Columns give label index, mode (Debug,
pretty Debug, Display, alternate Display in order from zero), failure
index (zero disables), result byte and ordered hex writes.

## Implementation and comparison

Test results: 143 tests passed. Two locked release builds of the
fork and probe compared identical. Each matched 442/442 traces,
including 338 errors and 52 one-past controls. Removing the pointer
increment changed I8 to U128. Shortening each of the two length
immediates independently truncated the corresponding write.
Six existing compiled windows match all 3,954 bytes without masks,
including core's write, field and indentation helpers. These are
historical placements and sysroot evidence, separate from the fresh
behavior builds. No new registry window.

## Results and limitations

The probe decodes zero with twelve Rust NonZero types and constructs
Reserved separately. The target starts at a synthetic tag 4 record,
so producer reachability and decoder ABI remain open. No full link,
unwind execution or identity gate. Baseline catalogue-check failed
at tools/byte_progress.py:390 (comparison evidence must be hash-pinned).
Next follow tag 5 through its nested allowed range and found value.
