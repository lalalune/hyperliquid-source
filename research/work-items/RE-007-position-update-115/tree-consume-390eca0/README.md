# RE-007 #3916 risk | Forward traversal of promoted position storage

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 28ee43aaab17e015b00ebd0a812977f5257e7f88 supported keyed tree updates
only. src/node115-position-transition/src/tree.rs adds an independent
forward drain projection including the order of node release requests.

## Reproduce

Run `bash research/work-items/RE-007-position-update-115/tree-consume-390eca0/replay.sh`
from root. [Offline log](offline.log) records tools, hashes, FDEs, bytes,
locked Cargo tests and comparisons. Static parsing and synthetic Rust only.
The replay reuses the sibling bulk and physical merge traces to construct
rebased inputs and extends the tree-search operand interpreter for next().

## Evidence

ELF VA minus 4096 gives text file offset. Calls 0x420610d and 0x4206408
in 0x4205f50 consume triples from [0x390eca0,0x390f04a). The caller reads
keys at +0x2c8 with stride 8 and positions at +0 with stride 64.
The helper decrements remaining at iterator +64 and descends edge zero
at +0x328 on first use. At 0x390eea0 exhaustion loads parent +0x2c0,
saves edge +0x320 and issues a release through slot 0x64df4a0 before
testing parent length +0x322. A separator moves the cursor to the first
leaf under edge slot+1 at 0x390ecff. Zero remaining at 0x390ed49 drains
the right spine. Thus recursive inorder visits with postorder releases
model the full valid forward stream. The probe records releases without
freeing storage. Local invalid link and length errors are Rust safeguards.

## Results and limitations

Change types: non-ui
Test results: 34 tests per profile. Both rustc builds match 395776/395776
unmasked bytes over 70 images, 3956 triples and key/row payloads including
350 separators, and 500 releases. Wrong key stride selection and wrong
internal release size fail at offsets 568 and 7920 respectively.
Proof of change: the prior keyed interface could not emit the drain stream.
No compiled match or registration requested. node115-w20-sysroot-mono-390eca0
is already rust-alloc. No allocator internals, reverse iteration, panic
paths, height-eight loops or full gate claimed. Next connect this order to
occupied writeback and residual insertion for promoted destinations.
