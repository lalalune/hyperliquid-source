# RE-008 · #3926 · Can both mempool frames fit at the #115 addresses?

**Yes.** The registered pruning probe emits an 88-byte frame for an
84-byte slot. Changing only its codegen-unit count from 16 to 12 preserves
the entire compiled function and produces an exact fit. The admission
frame then fits immediately after it. All placements below use ELF virtual
addresses with exclusive ends on Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Component `consensus`, static identity evidence. Starting main
`ad09a43daae7968257e53642b9a83bf38569deaf`. Shared checkout at validation
`7e3a3e2f96ee21726add273531791fe1555c8eb8`. No diff between those revisions
in the selected probes, base map, registry shards, linked dependency bodies
or comparison readers. Both show 716 consensus windows and 307,738
compared bytes. The [pruning](../RE-008-node115-mempool-prune/) and
[admission](../RE-008-node115-mempool-admission/) comparisons from
`e70b09a8287043d3a9967a00992ae8fb6af7038c` exclude trailing CFI padding
and link fields. Neither selected fp-consensus row has an unwind verdict.
Local overlap check only. No network, live PR count or submission.

## Reproduce

From repository root with Bash, taskset, GNU objdump 2.47, Python 3.14.10
and local rustc 1.95.0 (59807616e, LLVM 22.1.2). Set RUSTC to the actual
compiler path if outside the conventional rustup directory. [build.sh](build.sh)
runs one compiler at a time on one CPU, O3, PIE objects, overflow checks on.
The existing Rust probes use the sysroot, local L1Map and a local storage
rlib. No Cargo graph, external downloads, linking or execution of probes
or captured code. All generated objects stay under ignored scratch.

```sh
set -eu
p=research/work-items/RE-008-node115-i3926-pair-b
w=work/i3926-pair-b
mkdir -p "$w"
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" > "$w/first.json"
bash "$p/build.sh" > "$w/second.json"
cmp "$w/first.json" "$w/second.json"
cmp "$p/records.json" "$w/first.json"
```

## Evidence

Change types: non-ui

Test results: Two clean builds on the validation revision produced
byte-identical reports. The original 16-unit build fails exact frame
comparison in both runs. The 12-unit and single-unit pair passes.
Repository-wide checks are coordinated separately.

Proof of change: [Raw inputs and placements](records.json) record the
original and replacement frames, complete exception sections, relocations,
target bytes, decoded call-site rows, object hashes and sampled callers.
[verify.py](verify.py) uses the existing ELF and unwind readers. It checks
the header index against the FDE's own PC and extent, the complete Rust
STT_FUNC against registered bytes and its relocation sites against each
prior census. The two tables end at the following FDE's LSDA pointer.

Runtime logs: [Offline comparison](validation.log) includes versions,
source digests, commands and control results. No runtime behavior claim.

| Function | Header row | FDE | Exception section | Rows / calls |
|---|---|---|---|---|
| 0x2e210f0..0x2e215e6 | 0xbeff44 | 0x11b2548..0x11b259c | 0x288880..0x2888c0 | 9 / 12 |
| 0x2e215f0..0x2e2183d | 0xbeff4c | 0x11b259c..0x11b25f0 | 0x2888c0..0x2888f0 | 6 / 8 |

The next physical FDE at 0x11b25f0 describes 0x2e22210 and references
0x2888f0. Direct E8 calls at 0x2e18ce0, 0x2e18e69, 0x2e1f0ff and
0x2e1fdca reach pruning. Calls at 0x2e0d7c1 and 0x2e1aaac reach admission.
The verifier disassembles each containing unwind range from its start.

The call-site table uses offsets relative to the function start. Looking
up return PC minus one distinguishes two calls to the same set destructor
at 0x246fa80. Pruning's normal call at 0x2e2158b has no pad. Its cleanup
call at 0x2e215d3 has action 1, filter −1, pad 0x2e215e0. Admission's
0x2e21814 and 0x2e21829 have that action with pad 0x2e21837. Both pads
call via 0x64df4c0, whose RELATIVE addend resolves to the registered
20-byte `panic_in_cleanup` at 0x1680cab. This supports a shared
second-panic path. The tables alone cannot establish which calls throw.

## Implementation and comparison

Both pruning objects end with this FDE. Its section offsets move from
[880,968) to [716,800). The last non-nop instruction ends 82 bytes into
the record. Rounding those section ends to eight requires six trailing
nops in the first build and two in the second. The original placed
length word begins with 0x54 instead of 0x50 and four extra zeros would
overlap admission. No padding was removed. Twelve units suffice for this
probe. The original compiler partition is unknown.

Exploratory builds with the same pruning flags and 8 or 32 units also
gave 88-byte frames. Four units gave 84 bytes but changed the function
to 2,828 bytes. One and two units gave 8,274 and 1,651 bytes of code
respectively. The two-run comparison retains 16 as the baseline and
12 as the candidate.

The two accepted frames each match 73/84 bytes before placement. The
shared zPLR CIE at 0x103d604 matches 28/32. The two exception sections
match 112/112 raw, including three trailing bytes after each decoded LSDA
(61 and 45 bytes). That gives 286/312 raw and 312/312 placed. The only
writes to copies of compiler records are the FDE backward CIE distance
at +4, PC32 to text at +8, PC32 to LSDA at +17 and CIE PC32 at +19 to
DW.ref. All PC32 addends are zero. The second FDE and LSDA placements
follow from the first addresses plus the emitted sizes.

Separately, two data-relative header entries match 16/16. Both input
DW.ref slots carry R_X86_64_64 to rust_eh_personality with zero addend.
The shared zero slot at 0x64efa28 matches 8/8 and its R_X86_64_RELATIVE
record at 0x15f798 matches 24/24. The addend 0x5cad7b0 names the
registered 1,439-byte rust-std body, rechecked in full. No metadata masks.
The 360 bytes include shared and linker-generated records only once.

Existing code windows remain 0/2 raw-equal, 2/2 relocation-qualified,
0 unmatched. Of 1,859 bytes, 1,780 agree raw and 1,859 after replay of
the registered endpoints. Each of the 20 PLT32 or GOTPCREL fields
occupies four bytes with addend −4. The report lists each offset, kind, symbol,
addend and endpoint. The independent object controls change the LSDA
relocation addend, DW.ref kind, CIE rule, last nop, landing pad or LSDA
padding. All 12 corruptions fail, as do bit-zero flips at all 360 placed
metadata positions.

## Results and limitations

This is conditional placement at observed addresses using two separate
Rust probes. No original link order, complete helper graph, vtable,
whole-node identity, new window credit or gate change is claimed. The
decoder, weight and destructor implementations remain separate. Next
check whether the pruning collector at 0x235c990 can reproduce its full
854-byte extent and cleanup table in the same build.
