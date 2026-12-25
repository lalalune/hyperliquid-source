# RE-004 #3913 · Resolve the shared writer in the fee trial caller build

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `98643dad0eaa5dbeb5fa3577e76d4bb45532bd81`. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: map-callers left 0x4717440 at 355 versus 363 bytes.
This experiment inlines the account Hash method and retains a second
IndexMap lookup with an eight-byte key. The writer relocations show
both lengths reaching the same section. Removing that retention while
keeping the inline attribute reproduces 355 bytes (single-map control
in the log refers to key width). The extra instantiation controls
code generation only. Its existence in the original program is unknown.

Test results: two clean builds agree. The two 391-byte wrappers at
0x5133510 and 0x51336a0 call the same compiled 0x3ed25b0 reverse search,
0x4716880 forward get and 0x4717440 hash. Forward get also calls that
hash and 0x3ee6c20. The hash has one PLT32 field at +117, addend -4,
targeting the 471-byte writer at 0x45927a0. The writer matches raw
with no relocation. The other six match after placement. Total
2297/2411 raw, 2295/2295 outside 116 relocation bytes, 2411/2411
placed without masks. Each one-byte low-bit corruption failed equality.
The two wrapper unwind programs have four extra trailing zeroes each.
The other five match with no padding difference.

Runtime logs: offline.log records source digest, writer users,
raw object and target bodies, fields, diagnostics, CIE and CFI,
then VA, raw equal, extent, excess padding and the negative build.
check_graph.py reuses map-callers' symbol, panic, location and GOT
checks on this build. Only compiler outputs are compared.

## Reproduce from repository root

Python 3.12, rustc 1.95.0 (59807616e), child-lookup Cargo.lock and
vendor remaps, offline release library with overflow checks, opt-level
3 and 16 codegen units. MIT key.rs is added in a temporary directory.

~~~sh
p=research/work-items/RE-004-node115-start-fee-trial/shared-writer
mkdir -p work
python3 -B "$p/check_graph.py" >work/shared-writer.log
cmp work/shared-writer.log "$p/offline.log"
rustfmt +1.95.0 --check "$p/key.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

The two additional functions already have comparison windows.
No registration or gate requested. The experiment does not prove
global layout, panic implementations or runtime equivalence. Next
check the transition through slot 0x64e50b8 against the separately
compiled 0x3c18390 body and its argument layouts.
