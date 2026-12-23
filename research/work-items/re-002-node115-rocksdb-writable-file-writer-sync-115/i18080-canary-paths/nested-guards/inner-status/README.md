# RE-001 #18080 — Which nested status reaches the two-call snapshot?

Storage / RocksDB, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `30b4686970181e719206ee1c57c9d67acc6f5eb6`.
Static offline analysis. No captured execution or changes to the shared model.

## Reproduce

From root on Linux x86-64, Python 3.12.3 with assertions and Capstone 5.0.7.

```bash
n=research/work-items/re-002-node115-rocksdb-writable-file-writer-sync-115/i18080-canary-paths/nested-guards
q=$n/inner-status
(cd "$n" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/transfer.py" > /tmp/i18080-transfer
cmp "$q/transfer.log" /tmp/i18080-transfer
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Previously the caller walk injected a SyncInternal result. The parent
guard check authenticates both bodies and guard edges. The new walk
tracks call and copy events over the complete normal CFG from 0x604c900
to RET within [0x604c900,0x604d4a7). It reaches four distinct sequences.
Each passes a local +0xc0 slot in RDI. The call at 0x604cc83 feeds
0x604cc86 then 0x604cc9c. Calls at 0x604d1a0, 0x604d1ea and 0x604d3aa
converge on 0x604d1ec then 0x604d1f8. Either pair transfers the low
word to [RBP], the saved sret pointer. The log records raw FDEs at VA
equal to file offset, full unmasked hashes and selected instruction
bytes at file offset VA minus 0x1000.

In Sync [0x6052800,0x60529ee), RDI points at RSP+0x10 for this call.
A bounded operand interpreter follows the move from 0x60528f4 to
0x6052875. The caller saves AX to [RSP]. With no old pointer AL survives
to 0x6052951. Otherwise the call at 0x6052939 clobbers volatile registers
in the analysis and 0x605294d reloads AL. Only this low byte selects the
writer store. Both calls have occurred when the outer check fails.

## Comparison and limitations

All 2048 combinations of 256 codes, subcodes 0 and 255 and four old/new
pointer presence pairs agreed. Synthetic non-null tokens are distinct.
Zero clears +0x88 and releases any new pointer at 0x6052870 after the
store. Nonzero sets +0x89 and transfers the pointer to the caller's
output slot before the check. Neither case returns on mismatch. A
preliminary assumption that only the old pointer was released failed
on zero code with new state. The replay checks both sites and ordering.

Omitting either inner copy loses a required trace. Shifting the first
outer load by one byte changes the writer store for 0xff00 in all four
pointer pairs. Shifting the reload changes only the two with old state.
These are analysis controls. No ELF modifications or normalization.

Assumes ABI-preserving returns, no external alias writes, successful inner
guard and virtual results in the designated slots. Pointer combinations
test the transfer logic without claiming all arise in production. No
virtual target identity, Rust equivalence, registry window or gate claim.
Next replay the controller's integrated handler with both reload routes.
