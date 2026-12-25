# RE-011 #3922 RPC block cleanup across nested unwinds

Component evm-rpc. Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b38ed523cf287f12c6a221764e2f981d0d91a149. Do the placed block
destructor candidates also explain their frame records, protected
calls and distinct remaining-field cleanup paths? Static ELF VAs.

## Reproduce

From root with fresh work/i3922 subdirectories and the adjacent
rpc-key-finish lock, cached tikv-jemallocator 0.6.0, Linux x86-64,
rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7. Only the reconstructed library tests execute.

    p=research/work-items/RE-010-node115-rpc-store-fifo
    b=$p/rpc-tree-unwind
    for x in tx-release block-release tree-release tree-unwind; do
        bash "$p/rpc-$x/build.sh" || exit 1
    done
    python3 -B "$b/replay.py" >work/unwind.log
    cmp "$b/offline.log" work/unwind.log
    sha256sum -c "$b/MANIFEST.sha256"

## Evidence

Change types: non-ui

Proof of change: Prior packets compare the executable bodies and
outer FIFO caller table. Here each object's .rela.eh_frame identifies
the code section and its own .gcc_except_table. All five tables agree
verbatim including their action data. The ten calls with local pads
are checked against decoded instruction boundaries and expected routes.

| Code start | FDE | Raw / placed bytes | LSDA | Raw bytes |
|---|---|---:|---|---:|
| 0x57e26f0 | 0x137a730 | 53 / 64 | 0x3cf724 | 32 |
| 0x57e1d60 | 0x137a558 | 82 / 92 | 0x3cf668 | 36 |
| 0x4df7f70 | 0x12ff86c | 77 / 88 | 0x37b380 | 48 |
| 0x51dda90 | 0x132eb88 | 70 / 80 | 0x395ca0 | 20 |
| 0x524e570 | 0x1336df0 | 97 / 108 | 0x39bac4 | 16 |

Runtime logs: offline.log preserves complete bytes, offsets, calls,
table rows and both map frame candidates. The short Parent protects
Timeout at 0x57e2762 and drops optional Qc on unwind. Timeout protects
the iterator at 0x57e1df6 and drops Rows on unwind. In the long Parent,
0x4df8086 lands at 0x4df81d4, releasing Rows at +104 and then optional
Qc at +144. The map call at 0x4df80a3 lands at 0x4df81cf and jumps over
the Rows release. Both cleanup calls have separate action-1 pads through
0x64df4c0. This supports the same remaining-field order after inlining.
The first iterator unwrap and the map unwrap have local UD2 pads.
The second iterator unwrap has no local pad.

## Implementation and comparison

Use the unchanged RE-008 cleanup.rs from rpc-block-release. ThinLTO,
checked overflow, opt-level 3. Retain 16 units for parents and Timeout,
two for the trees. The default map FDE has extent 112 versus 108 and
is unmatched. Enabling the existing timeout-tree retention option
produces a complete 108-byte record while preserving all 849 map code
bytes, six RELAs and the referenced Location. No trimming or masks.

Resolve PC32 references to code and LSDA at +8 and +17 and recompute
the backward common information entry pointer at +4. The shared 32-byte
CIE at 0x103d604 has 28 raw bytes equal. Its +19 PC32 refers to
DW.ref.rust_eh_personality via 0x64efa28, RELATIVE to 0x5cad7b0.
Count the shared record once. The five selected frame records, five
tables and CIE give 559/616 raw and 616/616 placed bytes.

Test results: Repeated timeout-tree builds reproduced offline.log.
Changing each placement field, record head or table byte failed equality.
Redirecting the long Parent iterator to the other valid pad changed the
decoded route and failed the expected call map. The prerequisite nine
tests passed. Repository make doctor and make verify passed during the
assignment. make catalogue-check reported stale research/catalogue/components.json
during concurrent main updates. Generated files were left untouched.

## Results and limitations

Suggest these as unwind evidence for the existing RPC cleanup comparisons.
No additional code registration or gate. Different partitions and the
alternate Block binding remain conditional. Personality implementation,
actual unwinding, full data layout and whole ELF identity remain open.
Next check the two panic entry paths through the linked Rust core objects.
