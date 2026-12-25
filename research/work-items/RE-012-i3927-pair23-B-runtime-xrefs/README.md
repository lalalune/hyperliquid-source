# RE-012 #3927 · Runtime polls, overlapping executors and sampler calls

The question is which #115 code remains outside the runtime comparison, which
component should account for the two CLI executors, and where their poll
states and callees lead. The target is Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source and catalogue baseline is `979e2fa219541d989738686f494d3d5c00d0d557`.
All addresses are linked ELF VAs before load bias. This is static evidence
for `node-runtime`. No gate change is requested.

## Evidence

### Who owns the two overlapping executors?

Use **node-runtime** as primary owner of the 21,799 bytes in
`0x2ae41e0..0x2ae6d66` and `0x2cde430..0x2ce0dd1`. Keep the two ABCI
references per body as cross-component edges. This inference agrees with the
[function inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv)
and gains independent support from both dispatches. [owners.tsv](owners.tsv)
records the instruction bytes and table words.

Both read a resume byte at object +0x21a. Each uses a separate command
selector at object +0xc0, subtracts 2 and selects 12 on borrow. The
[command names](../RE-012-node115-cli-command-target-table/README.md) use
the earlier parser attribution. Here are the observed destinations.

| Body | Selector table | Tag 2 | Tag 3 | Poll callee | Tag 4 |
|---|---|---|---|---|---|
| 0x2ae41e0 | 0x60411c | 0x2ae45b7 | 0x2ae5421 | 0x2aeaef0 | 0x2ae4ebc |
| 0x2cde430 | 0x60bfc0 | 0x2cde67c | 0x2cdf519 | 0x2cb6500 | 0x2cdefb5 |

In each body the tag 4 arm (translate ABCI state) passes
`l1/src/abci/state.rs:102:40` and `:113:9` to direct calls to
`0x422e410` and `0x422ed40`. The first call branches on its result before
the second. These are the only two LEA references to ABCI Locations in
each executor. Eight distinct `hl_node.rs` sites occur in each.
The third overlap, `0x564a680`, already has its 101 bytes registered to ABCI.

### Large bodies

[outer-states.tsv](outer-states.tsv) gives 86 entries from 13 dispatches.
It records each state load, jump, little-endian signed table word,
destination and first control transfer. Adjacent table bases are separately
addressed by the same body. They bound these candidate outer tables.
For example, interpreting the first word at 0x60bc24 relative to 0x60bc10
would yield a valid instruction start and a spurious sixth state.
Indices 1 and 2 of every outer table first call 0x1681e60 and 0x1681e80
respectively through the relative slots 0x64e1368 and 0x64e1360.
The common pattern supports completed and poisoned future paths.
The other destinations need internal state and cleanup analysis.

| FDE starts | State byte | Entries per body |
|---|---|---:|
| 0x2cbbbe0, 0x2af0660 | rsi + 0x21 | 5 |
| 0x2ad7140 | rsi + 0x58 | 6 |
| 0x2ad0db0, 0x2accee0 | rdi + 0x15d | 5 |
| 0x2cc1120 | rsi + 0x4e | 5 |
| 0x5a82670 | rdi + 0x1a5 | 8 |
| 0x2aeaef0, 0x2cb6500 | rdi + 0x71 | 5 |
| 0x5a64aa0 | rsi + 0x1d | 5 |
| 0x2cad9b0 | rsi + 0x6f0 | 4 |
| 0x2ae41e0, 0x2cde430 | rdi + 0x21a, r13 + 0x21a | 14 |

The remaining named body at 0x5a35f50 has no indirect jump in the
linear decode. [sleep.tsv](sleep.tsv) records the retry loop at 0x5a37850.
The call at 0x5a37890 imports `clock_nanosleep` with arguments 1, 0, r15, r15.
A zero result returns to 0x5a37850. Code 4 adds the remaining seconds
and reloads the fractional field before 0x5a37852. Other errors branch
to 0x5a38bd9. The initial duration and eventual thread lifetime remain open.

[calls.tsv](calls.tsv) retains all 4,342 linearly decoded call instructions
in these 14 FDEs. There are 1,482 direct calls, 2,347 via relative slots,
192 imported-symbol references and 321 unresolved register or memory calls.
The four `pthread_detach` calls occur at 0x2ada121, 0x2aeb3e0, 0x2caf48b
and 0x2cb69f8. Import names come from GLOB_DAT and the dynamic symbol table.
PLT addresses remain addresses. A static call site does not prove execution.

### Closure and sampler comparison

[closure.tsv](closure.tsv) joins every Location closure start and end to
the pinned byte catalogue. Each existing comparison has its target hash
and complete FDE extent checked. This leaves **69 FDEs and 489,656 bytes**
without an aligned comparison, down from the issue's historical 72.
The two listener candidates have 2,429 bytes each against 2,727 and 2,722.

| Catalogue classification | Bodies | Target bytes |
|---|---:|---:|
| Raw equal | 8 | 1,124 |
| Equal only outside registered fields | 22 | 20,794 |
| Extent mismatch | 2 | 5,449 |
| Absent | 67 | 484,207 |

The broader 877-function inventory includes 690 aligned first-party
runtime windows, 25 other aligned windows, two extent failures and 160
unregistered bodies. Four more aligned first-party runtime windows
(1,179 bytes) fall outside it. [allocation.tsv](allocation.tsv) identifies
all 29 exceptions. This reconciles the catalogue's 694 windows with the
older inventory without assigning dependency bytes to runtime.

[sampler.tsv](sampler.tsv) groups the 151 decoded `ff 15 disp32` callers
of slot 0x64e1028, whose RELATIVE addend is 0x1562120, by other callee
addresses in their complete FDEs. Of the 113 callers without aligned
comparisons, 94 call 0x4771f70, six call both 0x47718a0 and 0x5bb59d0,
six have only 0x5bb59d0 among the four grouping keys, one has both
0x5bb59d0 and 0x1547530, and six have none of the keys.
0x4fc1660 and 0x4fbcb40 share 0x4771f70. The similar-sized 0x4fcb590
instead calls 0x47718a0. The next call in file order is a diagnostic,
not a claim of control-flow succession.

The issue's 85-caller set lacks an explicit membership list. The whole
executable scan yields 113 unmatched callers of which 43 appear in the
older 858-FDE survey and only 0x2a45950 in the counted 877-function
inventory. The wider list is a set of leads, not an ownership assignment.
Calls through loaded function pointers and tail jumps are outside this scan.

## Reproduce

From the repository root with Python 3.12.14 and Capstone 5.0.7
(x86-64, Intel syntax, skipdata disabled), tested on Darwin arm64 25.6.0.
The verifier reads the ELF, two closures, two inventories and a streamed
catalogue. It decodes the pinned .eh_frame records and checks the full
extent of each selected linear disassembly. The .text file offset is VA
minus 0x1000, .data.rel.ro uses VA minus 0x2000, and the table and
.eh_frame offsets equal VA. Section layout was checked using GNU readelf
2.47.20260726 with `-WS`.

```sh
p=research/work-items/RE-012-i3927-pair23-B-runtime-xrefs
python3 -B "$p/verify.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

If the catalogue has advanced, replay against its recorded revision.

```sh
git show 979e2fa219541d989738686f494d3d5c00d0d557:research/catalogue/byte-coverage.json > work/3927-runtime-coverage.json
python3 -B "$p/verify.py" --coverage work/3927-runtime-coverage.json
```

[offline.log](offline.log) records the replay. [metrics.json](metrics.json)
contains input hashes and totals. Controls reject a shortened target,
a changed body hash and a redirected completion panic. A wrong-base
table entry supplies the fourth counterexample. No captured executable
was run. The catalogue's comparison classifications are reused as recorded.
No masks, Rust implementations, build results or new aligned comparisons
are introduced here. Full helper, relocation, vtable, TLS, signal, unwind
and runtime behavior equivalence remain open. Next trace the 321 indirect
calls through their defining loads and validate the nested state writes
against the outer dispatches.
