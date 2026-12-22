# RE-011 #3922 · AccountOverride diagnostic field array

Does the entire seven-name slice array used by the evm-rpc unknown-field
branch match a separately compiled and linked Rust static, including its
relative relocations and every referenced string?

Base main 2014a59d0c9c9b36d5c2e21766adff8f8faa6645. Linux x86-64 node #115
at artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All addresses are ELF virtual addresses. Offline only. MIT probe.

## Reproduce from root

    p=research/work-items/RE-011-node115-m-evm-rpc-b
    python3 "$p/replay.py" && (cd "$p" && sha256sum -c MANIFEST.sha256)

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc +1.95.0
(59807616e) and its bundled rust-lld. Replay uses a temporary directory
under work for these build steps with the corresponding output paths.

    rustc +1.95.0 --crate-type=lib --emit=obj -O -Crelocation-model=pic "$p/fields.rs" -o work/fields.o
    "$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" -flavor gnu -shared -Bsymbolic work/fields.o -o work/fields.so
    objdump -d --start-address=0x2745310 --stop-address=0x2745472 artifacts/node/115/hl-node

## Observations

The indexed FDE at 0xd517f0 spans [0x2745310,0x2745472). Decoding
the complete range shows the branch at 0x2745430 to 0x274543b.
The RIP-relative LEA at 0x274543c yields 0x643add0 in r8. ECX gets
seven, RDX gets r8 at 0x274544e and the call goes to 0x2cf1270.
The rebuilt symbol has seven 16-byte entries. The candidate interval
[0x643add0,0x643ae40) had no intersection with registered data windows
on this revision. The preceding slice names a field index diagnostic
and the following slice names childVaultAddresses.

fields.bin is the linked source symbol. records.json retains both raw
images, the branch argument setup, both RELA sets and the common ordered
string values. All 112 bytes compare directly, including seven zero
pointer words. Both ELFs have R_X86_64_RELATIVE with symbol zero at
each entry start. Addends are image-specific. Replay follows each
through its own .rodata and compares the exact length-delimited bytes
(76 total). No table bytes masked. The candidate row references the
target relocation census. Rejection controls cover shifts of one entry
either way, each pointer shifted one byte, each relocation removed,
each length bit zero toggled and the two 23-byte aliases exchanged.

## Attribution and limits

RE-011-node115-stream-f-logic-byte-matches supplies the visitor's field
spellings and ordering evidence. RE-011-i3922-evm-rpc-expecting-and-visitors-raw-equal
already located the table for a code displacement. This adds a whole
linked data comparison with independent pointer resolution. The name
AccountOverride is inferred from that visitor. This checks an explicit
Rust array, without claiming the original derive source, linker placement,
string allocation boundaries, vtables or broader module identity.
Only the table is proposed for registration. No gate changes.
Bundled linker version is LLD 22.1.2 (/checkout/src/llvm-project/llvm 1cb4e3833c1919c2e6fb579a23ac0e2b22587b7e) (compatible with GNU linkers).
