# RE-002 / #11390 — BTreeMap owning iterator drop

Foundation, rust-alloc, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c. This proposal revisits
node115-p01-btree-intoiter-u64-vecrow-drop-24842d0 in storage-p01-rebuilds.json.
It requests no gate or additional coverage for an overlapping extent.

## Evidence

GNU readelf -wf gives FDE 0006b6f8, VA [0x24842d0,0x248444b),
file offset 0x24832d0. Direct call 0x2bdf082 and tail jump 0x2c9116b
both reach the start. target.log records GNU objdump -d -Mintel
--start-address=0x24842d0 --stop-address=0x248444b on the pinned ELF.
The log omits the file banner and trims trailing spaces. Ignore nearest dynamic symbol labels.

The loop steps 632 bytes. For each half (offset 0 or 0x120), tag 2 at
+0x30 skips the inner release. Otherwise the signed word at +0x58
must be positive to release the pointer at +0x60 with size shifted left
five and flags zero. The instructions at 0x24843b4 and 0x24843f0 are
short and near JLE. The former model emitted JE at both, differing at
+0xe4 and +0x121. The separate +0xb8 word retains explicit high-bit-only
sentinel and zero checks.

inner.rs replaces only the In definition in the MIT RE-009-node115-btree-intoiter-drop
probe. Its private tuple models the observed guard and release directly.
A positive count assumes a valid matching allocation. This compile-only
model does not establish the original Rust type, valid count domain,
row ownership or allocator implementation. The next question is which
producer initializes the two signed words. A single-crate optional-buffer
trial emitted four signed tests (346 bytes). A named-field variant with
extra layout assertions also failed comparison (body SHA-256
6748304a475042210963d87a5f908472af489493ff96f28952be4f3b75a0615c).
The earlier packet and its negative results remain unchanged.

## Offline replay

From this directory with rustc 1.95.0 on PATH, Linux x86-64 target std,
Python 3.12.14, pyelftools 0.33 and GNU binutils 2.47.20260726
(tested on aarch64 macOS), run

    shasum -a 256 -c MANIFEST.sha256
    python3 -I replay.py | diff -u comparison.json -

An optional repository root argument supports a detached proposal.
The script checks the original Rust inputs, match.json and rebuilt.bin
by SHA-256. It builds twice in temporary directories using four rlib
codegen units, edition 2024, -O, overflow checks and ThinLTO. capture.sh
replaces the linker and saves only the model objects for inspection.
No Cargo dependencies, executable output or node execution.

comparison.json includes both raw comparisons and all differences.
The prior object matches 365/379 raw and 377/379 after relocation.
Both new builds match 367/379 raw and 379/379 after applying S+A-P
to the three verified four-byte fields, without masks. PLT32 calls
bind to dying_next at 0x2441210 (node115-rust-vendor-w5-rust-alloc-2441210).
GOTPCREL uses slot 0x64df4a0 with RELATIVE addend 0x635de30
(node115-native-w3-tls-0320, _rjem_sdallocx). This reuses registered
bindings and does not compare helper bodies, other data or the whole ELF.
Controls restore each wrong condition separately, change each target
displacement and reject both shortened and extended objects.
