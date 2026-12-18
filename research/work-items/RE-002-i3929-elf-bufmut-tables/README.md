# RE-002 #3929 · Which BufMut table does the transaction encoder use?

RR04 ELF integration, foundation allocation, vendored-crates dependency.
Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a81ed10f3. ELF VAs, exclusive ends. Static only. No gate change.

## Evidence

The [data audit](../RE-002-node115-data-objects/objects.tsv.xz) lists
fourteen 376-byte Rust vtables with zero bytes compared. The
[dispatch pairs](../RE-002-node115-hashbrown-bufmut-raw/) matched
two short methods per table and observed two exceptions in the
pointer sharing pattern. [Integer and float writes](../RE-002-node115-bytes-bufmut-link/)
compared 198 method bodies. This packet reuses its writer.rs and tests
all 45 entries together, including drop, the complete pointer sharing
pattern and the call from an additional compiled transaction encoder.

The writer symbol returns a pointer to a compiler-generated section
with 24-byte receiver size, alignment eight and 45 R_X86_64_64
relocations with zero addends. All 5,264 bytes of on-disk table storage
agree, including 5,040 bytes of zero pointer storage. For each table
the checker also reads the 45 R_X86_64_RELATIVE addends and checks
their FDE bodies against the corresponding compiler symbols. All
630 edges agree with a build of bytes 1.11.1. No target address is
inserted into compiler output. No edits to the original audit.

| Table bases | Distinct destinations per table | Library codegen units | Reserve |
|---|---:|---:|---|
| 0x63f44f0 0x63f4ad0 | 22 | 3 | 0x1437340 |
| 0x640a6f0 0x640d1c0 0x640dbd8 0x640e978 | 22 | 3 | 0x16e0cd0 |
| 0x640cc30 | 23 | 2 | 0x16e0cd0 |
| 0x6410290 0x64104b0 | 22 | 3 | 0x176d630 |
| 0x64108b8 | 23 | 2 | 0x176d630 |
| 0x6443500 | 22 | 3 | 0x231e050 |
| 0x64851b8 | 22 | 3 | 0x43bd910 |
| 0x649d658 0x64b7ae0 | 22 | 3 | 0x5963a10 |

The two exceptions have separate compiler symbols for put_int_le at
+288/+312 and put_int_ne at +296/+320. Their unlinked 129-byte
bodies are identical. The addends distinguish 0x171be90 from
0x171bf20 and 0x1770180 from 0x1770210. The three-unit probe merges
the two symbols. These are compatible profiles, not evidence of the
original codegen settings or unique names for identical bodies.

There are 310 distinct FDEs across all tables and 22 unlinked byte
patterns. Raw agreement is 25,342/26,984, with 28 entire raw matches
and 282 relocation-qualified matches. All 25,168 bytes outside 454
four-byte PC32, PLT32 and GOTPCREL operands agree. Parsed unwind
records agree. The checker verifies named memcpy and memset imports,
the drop tail via 0x64df4a0 to 0x635de30, and the bodies of four
panic helpers and six reserve helpers outside their own fields.
The 42 Location records agree in line, column and source suffix.
The paths differ in prefix and crate directory, so no path equality
or additional data credit. Transitive helper closure, allocator
identity and linked placement remain open.

Twelve tables and their reserve helpers agree in a single configuration
per table. The remaining two use 0x1437340, whose 127-byte body
requires the one-unit mixed probe. That probe separates the two
variable-width writers where these tables share them. Removing the
word-vector reserve reference in the one-unit build fails every
whole-table comparison. No existing method or helper window is
registered again.

## Transaction path

The checker scans .text for disp32 references ending at the next
instruction, decodes from the containing FDE and finds 42 RIP-relative
LEAs in 42 FDEs. The xref rows give table, caller bounds, LEA, next
call, GOT slot (zero for direct), and callee. This is a linear scan,
not a CFG proof of every use. At 0x4314314 the caller loads 0x64851b8
into RDX and calls 0x3ef37d0 directly at 0x431431b. The callee saves
RDX in RBX. Three arms call [RBX+0x48] with immediate tags 1, 2 and 4.
That slot and +0x50 both select the 74-byte writer at 0x43bdc90.
This resolves the earlier [47-byte mismatch](../RE-002-node115-tokio-alloy-hash/)
for that table in a separate build.

The new dependency window is 0x3ef37d0..0x3ef38ce. Alloy-consensus
2.1.1 EthereumTxEnvelope<TxEip4844> implementing Encodable2718 gives
one match among all equal-size FDEs, 234/254 raw and 230/230 outside
six fields, with equal parsed unwind records. The switch reference
at +27 selects 0x7bec18. Each of the five PC32 case addends minus
its entry offset selects the same block as the target displacement.
Only this routing check uses the switch. No separate .rodata claim.

| Arm | Tail destination | Length helper | Fields helper | Probe / target tail bytes |
|---|---|---|---|---:|
| Legacy | 0x14323d0 via 0x64df960 | 0x14328c0 | 0x1432060 | 722 / 720 |
| 2930 | 0x43290b0 | 0x14301f0 | 0x142faa0 | 494 / 503 |
| 1559 | 0x43294b0 | 0x142dc20 | 0x142d420 | 494 / 503 |
| 4844 | 0x432a470 | 0x142b800 | 0x142aee0 | 505 / 516 |
| 7702 | 0x43292b0 | 0x1428d10 | 0x1428460 | 494 / 503 |

The tail names follow from compiler relocations to the concrete
length and fields methods. Target GOT addends agree with the typed
routes. All five tail bodies differ in extent in this build. Keeping
an extra reference to each signed encoder produces a 260-byte
dispatcher. Neither probe executes or signs anything.

## Header list path

The second new window is 0x432b940..0x432bb89. A library probe of
`calculate_ommers_root::<Header>` with alloy-primitives 1.6.1 and
asm-keccak enabled emits 585 bytes. Its unlinked body starts at
offset 254 in bodies.bin. It is the only match among equal-size
FDEs, with 525/585 raw and 521/521 outside 16 four-byte fields.
The two new FDEs together give 759/839 raw and 751/751 outside
22 fields. Both are dependency comparisons. The table totals above
are unchanged.

The empty arm returns the compiled 32-byte empty ommer root. The
two loads at fields +210 and +221 address the high and low halves
of the same object. The first PC32 addend is +12, all other addends
are -4. Nonempty input takes the payload-length loop at 0x432b990,
stepping by 0x300 bytes. The list encoder selects the long form at
payload length 56. At 0x432baaf it loads 0x64851b8 in R15. The
loop at 0x432bad0 moves R15 to RDX and calls RBP at 0x432bad9.
RBP comes from GOT 0x64df888, targeting 0x1427910. The probe's
own vtable section and all 45 slots reproduce this table, including
the same sharing pattern and 22 complete method bodies. The payload
length, reserve, Header encode and overflow panic functions agree
outside their fields with equal parsed unwind records. The dispatcher
and this loop were built separately.

The loop's CIE, personality, LSDA and nine call-site records agree.
The compiler FDE has four extra trailing DW_CFA_nop bytes. The
unwind comparator reports padding. The default dependency build
without asm-keccak emits 614 bytes. The assembly-enabled probe
still differs in the hash callee at 0x467f040 (175 versus 405 bytes).
The source and target panic Locations both use column 9 but differ
at header.rs lines 452 and 455 and encode.rs lines 443 and 409.
The reader should treat these as unresolved source and build
differences. No empty-root constant or additional helper is registered.

## Reproduce

Linux AMD64, rustc 1.95.0 (59807616e), Python 3.12.3, NumPy 2.3.5,
Capstone 5.0.7. The [harness](../RE-011-i3922-jsonrpsee-server-glue/harness/)
supplies the locked dependencies including tikv-jemallocator 0.6.0.
ThinLTO, optimization level 3, overflow checks enabled. Run at repository root.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-bufmut-tables
h=research/work-items/RE-011-i3922-jsonrpsee-server-glue/harness
cargo +1.95.0 fetch --locked --manifest-path "$h/Cargo.toml" --target x86_64-unknown-linux-gnu
for d in A B; do
    bash "$p/build.sh" "work/i22header$d"
    bash "$p/ommers.sh" "work/i23k$d" "work/i22header$d"
    python3 -B "$p/check.py" --check "work/i22header$d" "work/i23k$d" >"work/i23$d.report"
    cmp "$p/offline.log" "work/i23$d.report"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Generation used --record on A then --register on B with upsert_windows
in dep-vendored-crates-06. [records.json](records.json) and
[bodies.bin](bodies.bin) hold both new windows. [offline.log](offline.log)
includes each distinct compiled method pattern once and target ranges,
FDE addresses, hashes, raw counts and offset/kind/raw/destination for
each field. The checks reject a short table, changed size or alignment,
each shifted method pointer, truncated and opcode-mutated bodies and
the wrong alias grouping. Swapping all references to two distinct
96-byte writers preserves the alias pattern and fails the body check.
Changing each displacement changes its
decoded destination. Next test whether the short reserve form can
coexist with the merged variable-width methods in one build.
