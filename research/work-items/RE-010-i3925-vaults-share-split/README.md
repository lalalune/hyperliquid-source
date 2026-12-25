# RE-010 #3925 · Share settlement at 0x44af2f0

Vaults, Linux x86-64 node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT source based on ab47b2846f30903fe17be6a672ff3ef261fe1e92, replayed
on 2911f2cf6a274d644bd5d85fd5bf27c751be6d5c. No captured code executed.

Can the same Rust event family used for deposit carry both legs of
withdrawal and reproduce the second lookup after a share update?
The existing [deposit harness](../RE-010-i3925-vaults-deposit-core)
had an empty V5. This experiment compiles settlement with that constructor,
deposit and drop path. Both builds produce the three observed tags and
the 224-byte result layout. Settlement remains unmatched.

## Reproduce

Run from repository root with fresh directories and cached locked crates.
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, x86_64-unknown-linux-gnu,
rustc 1.95.0 (59807616e, LLVM 22.1.2). Only independent tests run.
The linked comparison binaries are read as files.

```sh
D=research/work-items/RE-010-i3925-vaults-share-split
(cd "$D" && sha256sum -c MANIFEST.sha256)
mkdir -p work/v86
python3 -B "$D/rebuild.py" work/v86/c work/v86/d
python3 -B "$D/measure.py" work/v86/c work/v86/d > work/v86/replay.json
cmp "$D/records.json" work/v86/replay.json
rustfmt +1.95.0 --edition 2021 --check "$D"/*.rs
cargo +1.95.0 test -j4 --release --locked --offline --manifest-path src/vaults/Cargo.toml --target-dir work/v86/vaults --test share_split_115
python3 -m pytest -q tests/test_vault_split_body115.py
```

The build reuses the deposit strict variant and its existing locked
workspace, then extends the scratch sources. ThinLTO, opt-level 3,
overflow checks, l1 at 256 CGUs, base at 1 or 2, --emit-relocs.
Cargo.lock SHA-256 2f42e4940861861141af2c219d206c6c8a733b34c5989d859f2a579053e42dad.
Both fresh directories gave identical SHA-256 for each linked probe.

| Base CGUs | Probe SHA-256 |
|---|---|
| 1 | 642654a9cb75b9efac463fac0983f0564548765a5bc5df0466ecb9a071f5b5f2 |
| 2 | f513e87d33add93ad559c300dc23e70afbe314ffc7561b1a168e325996ec8c97 |

## Evidence

The withdrawal call at 0x2c41138 uses slot 0x64e7bd8 with RELATIVE
addend 0x44af2f0. The FDE ends at 0x44b04b6 exclusive. All 954
instructions decode. See records.json for raw bodies, fields, calls,
frames, exception tables and helper comparisons. Each call row gives
site, zero-based field index and inferred role. The target has 95
PC-relative references including the two memcmp loads. Only the rebuilt
image supplies .rela.text. The check resolves direct calls, slots and
the two register calls separately.

The tag at vault +0 gates the set walk at 0x44af376. The two calls
to 0x44a9430 read the vault and child amounts. The initial search reaches
memcmp at 0x44af753 or 0x45578e0 at 0x44af7b0. The high bit of
follower +8 branches at 0x44afa02 to a Result unwrap panic with
qtys/mod.rs:847:1 and vtable 0x6493768. The second balance comparison
at 0x44afb81 precedes diagnostic 0x34 or debit. The update at 0x44afcdd
calls 0x44ad9e0 with the negated adjusted amount. A fresh search at
0x44afd57 or 0x44afdae can reach the missing-entry panic with
vault/mod.rs:745:58. Unsigned subtraction at +8 and signed subtraction
at +16 therefore act on the post-update row.

At 0x44b0034 the empty tag is 2^63 + 25. LEA at 0x44b006c subtracts
18 for the positive leader variant. ADD at 0x44b0086 subtracts 20
for the main event. The five doubles start at +8, vault and user at
+48 and +68, signed remainder at +176, leader option at +184 and
its amount and address at +192 and +200. Both linked builds store
these fields, including the high double store on the absent path.
The three one-bit mutations at 0x44b006f, 0x44b0089 and 0x44b00d6
are refused. A preliminary explicitly tagged leader enum instead put
the outer empty discriminant at +184. A unit-heavy enum with only
a String at V8 emitted a byte tag there. The retained Option<Leader>
uses a wider V8 to supply a niche. This is a layout hypothesis only.
Neither unused variants nor payload bytes of None have defined API
meaning here. Other is the fixture's tag 3 control, not a recovered name.

## Implementation and comparison

split.rs shares the deposit map, quantity helpers, strict clamp and
context. It uses an inlined copy of the checked ratio. The repeated
gap subtraction reports overflow and feeds the wrapped difference
to the subsequent add whose result is unused. The basis conversion
precedes the finite ratio check. The view, time pointer and mutable
ledger are inferred. Test-only adapters supply balance responses and
post-update effects. Amounts, debit, credit, diagnostic, report, the
actual reweight and the LazyLock initializer remain external boundaries.

| Complete FDE | Bytes | Instructions | Calls | Equal at offset | Aligned instructions |
|---|---:|---:|---:|---:|---:|
| #115 | 4550 | 954 | 34 | | |
| 1 CGU | 4415 | 938 | 33 | 299 | 391 |
| 2 CGUs | 4278 | 904 | 34 | 318 | 484 |

Equal-at-offset compares the common prefix length without masks.
Alignment uses SequenceMatcher with autojunk disabled, ignoring branch
destinations, call operands apart from RIP indirection, and RIP
displacements. It is diagnostic only. No masks applied to claim a
settlement match. Both frames reserve 0x178 vs 0x188. Both have one
protected iterator panic landing at UD2. Both recover all 31 literal
references by value including the 43-byte panic string, and 15 overflow
calls. The repeated gap report moves ahead of the first force in code
order. The single-CGU probe lacks navigate.rs:161:36 at 0x44b02a4.
The two-CGU probe retains both iterator panic locations but calls
an outlined 218-byte get_mut after the update. Its own FDE loads
memcmp and compares 20-byte keys with +0x218 and +0x2f6 node fields.
The 34 call counts thus differ in structure. The 17 non-library
Location references still differ in source path and coordinates.
The conversion formatter is 304 bytes vs 291 at 0x4592980.

The two force sites reference a 24-byte cell at 0x64f01c0 followed by
state 3, vtable 0x63fe250 and once.rs:219:20. The probe's zero-valued
initializer differs from 0x1568de0. The two methods and deque search
were followed from each build, once per address, with complete FDE and
normalized unwind comparisons. The only masks are four-byte PC32
or GOTPCREL fields listed in records.json. Each byte flip and each
one-byte truncation of these helpers is rejected.

| Existing helper | Bytes | Raw equal | Fields |
|---|---:|---:|---:|
| 0x45578e0 | 492 | 472 | 5 |
| 0x1568980 | 78 | 66 | 3 |
| 0x155fd80 | 78 | 66 | 3 |

The two shims are twins. These three dependency extents add no coverage.
No other helper equivalence is inferred from a call label.

## Results and limitations

cases.rs replays src/vaults/tests/share_split_115.tsv (SHA-256
3537614e693c17a3b6288daef082ce46498bb61ce1d38c66fafe6e11c0250f85)
from the [interpreted vectors](../RE-001-node115-vaults-behavior-vectors)
through both map forms. Each passes 93 settlements, 116 empty returns,
7 insufficient balances, 5 high-bit panics and 5 missing-row panics.
Tests check final counter and rows, receipt offsets and float bits,
debit and adjusted delta on success. The original deposit layout and
vector tests also pass. The Rust share_split_115 integration test and
97 split-body Python tests passed. This does not recover a full ledger,
unwind equivalence for the caller, or a component denominator. No gate
or registry change requested. Next isolate the mutable lookup after
0x44afcdd while retaining both iterator panic locations.

## Counted walk and saved overflow bit

RE-010 #3925, same #115 digest and toolchain as above. Source base
28aab18dadb7bedc0a6102d9313e7e723d30dfe9. This extends the initial
comparison without changing the original probes or records. Run the
commands above, then from the repository root run

```sh
python3 -B "$D/count.py" work/v91/e work/v91/f
python3 -B "$D/measure.py" work/v86/c work/v86/d work/v91/e work/v91/f > work/v91/extra.json
cmp "$D/counted.json" work/v91/extra.json
```

The single-CGU trials bound the walk by the set's own length and mark
the repeated subtraction overflow path cold. Both changes are codegen
hypotheses. Both trials pass the same settlement and deposit tests.
Each linked output reproduced across fresh directories.

| Child argument | SHA-256 | Bytes | Instructions | Equal at offset | Aligned instructions |
|---|---|---:|---:|---:|---:|
| Copied | 11d01bc50f3461f1965c74a7af8267fb7d0b598732046a33383840758fd63a63 | 4327 | 918 | 372 | 354 |
| Borrowed | 3fc5b920ac9691dfa22411a838dfe0223ca6aa8c920cb734e932d4589c0eedd9 | 4423 | 930 | 263 | 398 |

Both now have the target's 0x188 stack reservation and all 34 inferred
roles in machine address order with matching call forms (8 direct, 24
RIP slots, 2 register). The two memcmp calls are in the caller. Both
navigate.rs locations survive, including 161:36. The same checks for
the receipt writes, helper edges, lazy cell, iterator landing and literal
values apply. All 95 probe relocation fields per body are retained in
counted.json. Agreement on roles does not imply identity of callees.

The borrowed trial aligns more instructions but fails the child copy
check. At 0x44af3c0 the target forms rbp = rsp + 0x60. Starting at
0x44af57a the index is multiplied by 5 and scaled by 4. The last four
bytes at node + 24 + 20*i are stored at rsp + 0x70. The first sixteen
at node + 8 + 20*i go to rsp + 0x60. The second argument of the
0x44af596 call is rbp. The copied trial does this at 0x2d107 through
0x2d12b with rbx and stack offset 0x70. The borrowed trial passes the
element address directly at 0x2d129. Seven individual bit flips spanning
pointer formation, stride, both loads and stores and argument setup fail
the copy check. The observed temporary constrains lowering, without
identifying the source-level ownership type.

The [interpreted split](../vaults-split-body-115) distinguishes the
two subtraction reports from the addition report. The copied build now
reproduces their branch structure. After 0x44af83c, SETO saves overflow
in bpl, tested at 0x44af902 after the finite-ratio checks. The first
report at 0x44b0189 rejoins at 0x44af84c. The second at 0x44b01c2
leads to a duplicate of the addition at 0x44af91d. JO on the normal
path and fallthrough after JNO on the cold path reach the same addition
report at 0x44b020c. Both paths rejoin the multiply at 0x44af92b.
The probe carries the bit in bl and uses a different stack slot.
Six bit flips in branch conditions, the cold addition operand and the
return jump are rejected. These are static local checks on the recorded
paths, assuming the standard callee-saved registers. No external call
effects or full CFG equivalence follow.

The copied body is still 223 bytes short. There is no settlement mask,
registration or gate change. Next isolate the repeated gap subtraction
at 0x44af859, where the probe uses CMP while the target retains SUB
and feeds the wrapped difference to the cold addition.
