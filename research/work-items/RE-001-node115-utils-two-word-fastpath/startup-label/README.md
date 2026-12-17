# RE-001 #3929 — startup diagnostic label accessor

Node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 08325e50bafd79a15dedcca6173a68d6a24baa43. MIT standalone probe.

## Reproduce

Change types: non-ui

Test results: Python 3.12.3, Capstone 5.0.7, binutils 2.42, rustc 1.95.0
-O --crate-type=lib --emit=obj, no Cargo dependencies. From repository root

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/startup-label
python3 -B "$q/check.py" >work/label.log && cmp work/label.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) includes both build identity,
FDEs, relocations, decoded bytes and trailing JSON. Offsets in JSON
are relative to each individual hex buffer. No captured execution.

## Evidence

Proof of change: diagnostic-exits left the second print argument open.
The calls at 0x2ae6105, 0x2ae6227, 0x2ce0178 and 0x2ce02b1 all use
0x64e11d0 pointing to 0x15609d0. They spill RAX/RDX into adjacent
words at rsp+176 or rsp+64. This connects startup to the cell identified
in RE-012-node115-frame-read and RE-009-node115-maintenance-argument-cache.
The existing FrameRead::read_bytes PROGRAM in src/net-utils/src/tcp/asynchronous.rs
models this separately. A joined implementation should share one label
with the warning and error paths of src/hl-node/src/main.rs.

The ready state at cell+24 is zero. Initial state 3 goes through
Once::call with force=1, vtable 0x63fe250 and once.rs:219:20.
Both vtable bodies take the slot pointer, consume the option,
check poison, call through cell+0 (initially 0x15689d0), and install
24 bytes. Both returns from the accessor borrow cell+8/+16.
Addresses are ELF VAs. Subtract 4096 for text, 8192 for data.rel.ro,
12288 for data. The comparisons use actual FDE ends.

## Implementation and comparison

Two identical object builds. Resolve ELF PC32/GOTPCREL with S+A-P
using the named cell, table, location and helper slots. No masks.
Accessor 67/107 before placement, 107/107 after. Each std dispatch
body 66/78 then 78/78. All 16 individual displacement mutations fail.
The table assignment follows rustc vtable order. The two dispatch
bodies are indistinguishable by instructions alone.

## Results and limitations

Propose 0x15609d0..0x1560a3b as one reconstructed node-runtime accessor
using std LazyLock. Both dispatch bodies already have std coverage.
No gate. The initializer is 437 versus 331 bytes and excluded.
Next isolate its path selection and empty fallback. No whole log,
unwind metadata equivalence or final executable claim.
