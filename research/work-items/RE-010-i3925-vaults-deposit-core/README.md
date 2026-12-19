# RE-010 #3925 · Deposit result and constructor integration at 0x44ae810

Vaults, Linux x86-64 node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 8b0698645148f839c96aa6d762b596f534767e8d. MIT. Static analysis
and independently built Rust only. No new window or gate requested.

## Question and result

Can the deposit routine return actual amount and account data through
the type whose destruction and caller were previously matched?
The [drop harness](../RE-001-i3925-vaults-deposit-output-drop/README.md)
had a unit variant V4 and an opaque deposit stub. This build replaces
the stub with admission, ledger updates and follower bookkeeping, gives
V4 an f64 and a 20-byte account, and retains the three enclosing matches
in the same linked image. The deposit body remains unmatched.

## Reproduce

Run from the repository root using fresh directories. The builder copies
the drop harness, retaining its Cargo.lock, release ThinLTO, overflow checks,
256 units for the l1 crate and tikv-jemallocator 0.6.0. It also imports the
batch 7 ratio implementation, the two sets from src/vaults/src/deposit.rs
and the digest-pinned deposit vectors. No reference checkout is needed.
Python 3.12.3, capstone 5.0.7, pyelftools 0.33, rustc 1.95.0
(59807616e, LLVM 22.1.2) on x86_64-unknown-linux-gnu.

```sh
p=research/work-items/RE-010-i3925-vaults-deposit-core
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/build.py" work/v85/c1 work/v85/c2
python3 -B "$p/check.py" work/v85/c1 work/v85/c2 >work/v85/replay.json
cmp "$p/records.json" work/v85/replay.json
python3 -B research/work-items/RE-010-node115-vault-move-core-callers/verify.py
python3 -m pytest -q tests/test_vaults_i3925_deposit_output_drop_115.py tests/test_vaults_i3925_deposit_shares_narrow_115.py
```

The two main builds and one layout control each compile a linked probe
and a separate test binary. Two additional clean builds change only the
base crate's codegen unit count to two. Only the new test binaries run. Tests check
the in-memory offsets and the stored #115 cases. The repeat check compares
the complete extracted records, including linked bytes, symbols, references
and unwind records. It makes no whole-executable reproducibility claim.

## Observations

The [caller census](../RE-010-node115-vault-move-core-callers/README.md)
identifies four callers through slot 0x64e7bb0. The constructor at
0x44ae320 calls at 0x44ae5ad and checks for 0x8000000000000019.
Its successful path drops the temporary at 0x44ae7bf. The compiled GOT
entry in this experiment resolves to the new body and the direct drop
edge resolves to its DepositOutput specialization. The reconstructed
constructor retains the same protected interval +618..659 and cleanup
landing +1223, including the call into the new body.

At 0x44aefb4 the core copies 12 bytes to record +0x24. At 0x44aefc6
it loads the vault address, stores 16 bytes at output +16 and the
remaining four at +32. It converts the signed amount to double and
divides by 1e6. The instructions at 0x44aefe8..0x44aeffe materialize
0x8000000000000019, subtract 21, store the resulting word and store
the double at +8. Failure paths instead write a u16 at +16 and the
unadjusted word at +0. The previous 0x30-byte description of the
[move core](../vaults-move-core-115/README.md) describes a prefix.
The linked Rust Result occupies 176 bytes. Its success payload offsets
are +8 and +16, and the error begins at +16. This size is a layout
inference supported by the caller and drop code. Bytes beyond the writes
are not established as initialized.

The core compares a qword to 1 at 0x44ae82d, a dword to 2 at 0x44ae911
and a dword to 1 at 0x44aec78. The ordinary Rust enum emits all three
widths. A second build gives the middle variant a u32 payload and checks
that payload for zero on the first gate. It moves relationship from
+0 to +0x50 and followers from +0x50 to +0x30. Its constructor grows
to 1,263 bytes, Vault drop to 384 and deposit measures 2,713.
The layout test rejects these offsets for the primary reconstruction.
Neither experiment determines the original type names.

## Comparisons

All eight rows cover full .eh_frame FDEs. records.json holds the raw
bodies, both frame records, LSDA where present, relocation operands,
destinations and byte difference offsets for the equal-sized rows.
All PCs are unique. The seven matched rows already have evidence elsewhere.

| Start | End exclusive | Bytes | Raw equal bytes | Four-byte fields |
| --- | --- | ---: | ---: | ---: |
| 0x44ae320 | 0x44ae805 | 1253 | 1201 | 14 |
| 0x44e0b60 | 0x44e0ccf | 367 | 335 | 8 |
| 0x44e1250 | 0x44e13bb | 363 | 327 | 9 |
| 0x45578e0 | 0x4557acc | 492 | 472 | 5 |
| 0x421a3c0 | 0x421a51b | 347 | 284 | 16 |
| 0x421a520 | 0x421a67b | 347 | 283 | 16 |
| 0x14ca350 | 0x14ca3e4 | 148 | 136 | 3 |
| 0x44ae810 | 0x44af2e1 | 2769 | unequal extent | no mask |

Zero raw-equal, seven relocation-qualified, one unmatched. Of the
3,317 bytes in the seven, 3,038 agree raw and all 3,033 outside actual
PC32, PLT32 and GOTPCREL fields agree. Every one-bit change at bit zero
of each rebuilt byte and each one-byte truncation is rejected, including
redirected displacements. The checker compares 24 relative case labels
at 0x7d0004, both allowlists' 32 vector references, the three ratio
constants and the constructor literals. CIE, FDE and LSDA bytes agree
for these seven after checking and clearing the CIE link, initial PC,
personality and LSDA references where present. No placement is claimed.

Core comparison is diagnostic. Target 606 instructions, rebuilt 588
(2,724 bytes), 397 aligned by SequenceMatcher after eliding branch
targets and RIP displacements and distinguishing RIP calls from other
calls. Stack allocation differs by 16 bytes (0xf8 versus 0x108).
The emitted ratio block comes before the cold overflow paths. The
0x44af2a7 Option unwrap is absent. The other 23 calls pair by role
after that block movement. The register call association uses the
preceding rbp load from the memcmp slot. The protected unwrap at
0x44af1fe has a 13-byte LSDA interval at +2535 and a UD2 landing
at +2767. The probe has +2613 and +2722. The call to add_deposit
has no local landing in either body. The remaining 23 compiler data
fields are preserved, 12 with literal content witnesses. The product
clamp uses a sign mask in the probe where #115 uses separate bounds.

## Boundary controls and limitations

The [stored vectors](../../../src/vaults/tests/deposit_move_core_115.tsv)
come from the [behavior packet](../RE-001-node115-vaults-behavior-gates/README.md).
Both primary builds passed all 149 ordinary modes, including 47 successes,
96 rejects, three negative-amount panics and three missing-record panics.
The other 51 use nonzero high words. Constructing invalid Rust discriminants
would be unsound. The split control represents high word 1 for mode 1
explicitly and projects high word 3 away for mode 2. It passes all 200
(64, 125, 7, 4 respectively) despite the incompatible layout. Checks
cover both storage forms, returned amount bits and address, error tag,
pre-settlement equity, successful overflow counts, balance, record counters,
preserved middle bytes and timestamp. They do not establish every
intermediate event, overflow identity or production reachability.

Vault amount and capacity read fixture data. Debit, credit, diagnostic
destruction, event reporting and add_deposit are opaque call boundaries.
The no-op settlement matches the vector hook and does not insert a
missing follower. The black-box mutable references keep by-value account
copies observable. Time is modeled as three words. The ratio helper
accepts a caller location but the compiler elides the unused argument.
The helper destinations do not prove their full transitive bodies, error
vtables, panic locations, shared dependencies or whole-ELF placement.
No duplicate credit for drop twins or shared helpers.

## Code generation control

With two codegen units for hl_i3925_b2_base, both fresh builds retain
all seven surrounding matches, with the same 3,038 equal raw bytes.
The two_units record is an alternative comparison of the same addresses.
The core now has 2,746 bytes, 593 instructions, 462 aligned and 24 calls.
The checker binds each call to the paired direct symbol, PLT or GOT
operand and checks both B-tree panic locations against the emitted
source paths, lines and columns. In particular the missing 0x44af2a7
call reappears with navigate.rs line 161 column 36. The protected
0x44af1fe counterpart retains line 534 column 47. Its protected
interval starts at +2600 and its UD2 landing is at +2744.

This recovers an edge at a cost. The first check becomes a dword
comparison at [rsi]. It loses the distinction between mode 1 and
0x100000001 even though Rust source and object layout are unchanged.
The control therefore fails the binary entry-width check. No one build
has both the observed qword entry test and the full set of calls.
Next test the child traversal as a separately imported method while
keeping the first and second relationship checks in the caller's unit.
