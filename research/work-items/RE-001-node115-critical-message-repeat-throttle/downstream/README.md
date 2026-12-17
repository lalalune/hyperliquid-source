# RE-001 #3906 | Critical-message counts after 0x1509dbe

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 1a23d8a30d1061c3805b6f0fac6b2834cbaa75b3.
Checked on b738d8b37d036209e926f42e2b2f4090b8389ad7. The parent
`obligations.json` ends the ordered checks at 0x1509dbe. This extends the
static analysis independently of interval work a025c77db423a394b34bafdf3f67b6c08f561ab4.
Addresses are linked ELF VAs. See `../handler.gnu.txt` for the intervening
instructions and `after.log` for fresh selected bytes. No masks.

## Observations

On either proceed edge the handler saves the first predicate at stack +0xf
(before the join) and the later 0x1509f76 call's AL at +0xe. Slot 0x64e0af8
resolves to 0x1507f10. An empty outer range returns zero at 0x1508a57.
Reaching the nested end at 0x1508036 returns one at 0x1508a5b.

* At 0x1509fa0..0x1509fc9 the original R8 byte (0x1509b84, 0x1509dbe)
  XOR 1 selects a qword at state +0x180 for input 1 or +0x188 for input 0.
  INC, MOV -1 and CMOVNE saturate at unsigned MAX.
* The lookup at 0x1509ff9 uses state +0x120. Insertion initializes the count
  to zero at 0x150a149. Both paths reload the helper byte (0x150a079 or
  0x150a17a). At 0x150a18f..0x150a1b8 the record receives that byte at
  end-8, a saturating increment at end-0x28 and the current 12-byte sample
  at end-0x14. A nonzero byte forces the OR/JNE to 0x150a399, skipping
  the conditional +0x160 table. Neither increment is undone below.
* At 0x150a399 DL selects the following paths. AL below means the saved
  helper result. Long means the first predicate succeeded.

| AL | Long | Direct consequence |
| --- | --- | --- |
| zero | yes | 0x150a3fd enters further configuration checks |
| zero | no | 0x150a610 uses the drained count as a formatting argument |
| nonzero | yes | 0x150a8d5 clears only the long date word on a hit |
| nonzero | no | 0x150a3e2 clears the short date word and restores the drained qword |

Nonzero reuses the +0x140 table (0x1509bcb, 0x1509c2f, 0x150a3aa) and
0x15550f0 with the saved key at stack +0x150. Both the hit and insertion
tails select the same stores via opposite branches at 0x150a3dc and
0x150a8cf. Insertion first initializes both dates and count to zero
(0x150a874..0x150a8ab). Only the short path stores R11 from +0x110 to
end-8. Both return first word 0x8000000000000000 via 0x150a8f1.
The cleared dwords at end-0x30 and end-0x18 are timer base +8, where
0x154ce54 tests for zero and branches to the successful update.

On zero/short, +0x110 goes to +0x180 unchanged, including zero. Pointers
through +0x188 and +0xa0 supply argument four at 0x150a767 (array at +0x70).
The templates at 0x44d458 and 0x4399c8 include
`(not alerting because alerted recently)` and `[n_logs_swallowed: …]`.
The first output word is again the sentinel (0x150a62b, 0x150a78e).

## Interpretation and limits

A nonzero result rearms the selected interval. A short drain is provisional,
so the count can survive even though the separate statistics advanced.
This is a normal-return path analysis. The nested matching rules, complete
key equality, formatter internals, external effects and long configuration
branches remain open. Next check the nonempty nested match predicate.
No Rust, runtime, equivalence or progress claim.

## Offline reproduction

From repository root after `make index fde-index`. The first block reproduces
the baseline on the revision above. Text file offsets subtract 0x1000 from
VA and rodata offsets equal VA for these ranges.

```sh
d=research/work-items/RE-001-node115-critical-message-repeat-throttle
elf=artifacts/node/115/hl-node
git rev-parse HEAD
python3 -c 'import json,sys
for k,v in json.load(open(sys.argv[1])).items(): print(k,v["va"],v["end"])' "$d/obligations.json"
sha256sum "$elf"
python3 --version
objdump --version | head -1
grep -E '^0x(1509b70|1507f10|15550f0|154ce40)' work/index/node-115-fde.tsv
readelf -SW "$elf" | grep -E ' .rodata | .text '
readelf -rW "$elf" | grep -E '00000000064(e0af8|e0ae8|e0008) '
```

```sh
python3 "$d/downstream/verify.py" > work/downstream.log
cmp work/downstream.log "$d/downstream/after.log"
(cd "$d/downstream" && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 4.0.2, x86-64 Intel syntax. The checker decodes
861 instructions in the parent FDE and checks selected operands and
successors only. All four result pairs passed, including both relookup
tails. All 12 one-bit edits to private byte arrays were rejected by local
checks after authenticating the original. No captured code executed.
