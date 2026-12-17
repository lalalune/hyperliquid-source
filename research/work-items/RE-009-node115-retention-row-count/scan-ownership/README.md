# RE-009 #3910 storage scan ownership through count maintenance

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7691044d31dc47445c943fd02da3b86de58762b4. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: before.log preserves the original path capacity failure
with the new checkpoint_scan_layout test on the base. The exact temporary
directory length depends on PID. At 0x446932b the length at +16 determines
the allocation and memcpy size. The append at 0x44690e1 stores that same
value twice around the pointer, then the height. The scan now keeps the
canonical paths until selection ends and clones each admitted PathBuf.
Previously the joined buffer retained spare capacity.

At 0x4469481 the scan transfers count and the capacity/pointer pair.
The call at 0x38c5217 writes to rsp+40. The signed minimum capacity
takes the overflow branch after negation and returns the second word
without sorting. Success uses length at rsp+56 to bypass sorting below
two, select insertion below 21 or dispatch drift. All three converge at
0x38c5263 with the original pointer, length and capacity. The five words
passed to 0x3d5dab0 are base, cursor, capacity, end and keep count.
See ../collector-ownership for the conversion to 24-byte paths.

Test results: 1 through 21 accepted rows with a rejected directory,
a numeric alias, distinct allocations and pointer identity through skip.
13 tests per profile. The 94-byte single-layout compiler result remains
in offline.log. A second unrelated layout keeps alignment and stride live.
The relocation from discovery::scan selects the 32-byte specialization.
Both builds reproduce 94/100 raw and 92/92 outside two checked rel32
fields. All single-byte low-bit changes and truncation fail. This supplies
a concrete caller for registered rust-alloc 0x43bbe20, no new bytes.

Runtime logs: offline.log. Only Rust fixtures run. No captured execution.

## Reproduce

From root with cached locked dependencies, Capstone and Python as logged.

```sh
q=research/work-items/RE-009-node115-retention-row-count/scan-ownership
w=$(mktemp -d work/scan.XXXXXXXX)
bash "$q/run.sh" "$w" > "$w/result"
cmp "$q/offline.log" "$w/result"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

records.json uses decoded offsets in compiler.hex. No whole scan, diagnostic
ABI or maintenance body identity claimed. No gate requested. Next check
the allocator branch at 0x43bd550 reached from the accepted vector.
