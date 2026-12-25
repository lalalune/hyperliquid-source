# RE-011 #3918 | Account valuation from reserve and position rows

Component evm. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 668ac973fa3ac70b775b35dc0198cf6d2c993a3d required an external
quote callback even when both input collections were available.

## Reproduce

From the project root on Linux x86-64 with cached Cargo dependencies

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-reserve
bash "$q/replay.sh" >work/reserve.log && diff -u "$q/offline.log" work/reserve.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: src/evm/src/address_reads.rs exports vault_reserve.rs. account_with_reserves joins vault_account.rs to lending_quote without a supplied quote.
Test results: 2/2 new tests each in dev and release. Prior account and quote replays matched including negative controls. Only the changed vault_account.rs source digest line is excluded from log diff and recorded separately.
Runtime logs: offline.log records offline checks and selected raw instructions. Full FDE and byte listings in adjacent vault-account and vault-quote logs. No captured execution.

ELF VAs, text file offset VA minus 4096. In 0x44a9430 the
position pointer saved at 0x44a95e0 in rbx is searched for zero,
then passed in rsi at 0x44a967d. The same zero key and a zero
flag go to 0x3694920 with the reserve collection at r14+0x58.
Thus for immutable valid sorted collections the position lookup
can share the first hit. The reserve tree uses count +0x7f2,
first key +0x798 (initial index -1), left edge +0x7f8 and
first value at node start. The 0xb0 subtraction cancels on
first equality. The position tree similarly cancels 0x20.
Deque values skip 8 key bytes in 184 and 40 byte rows.
Second-side index and scaled amount are at value +0x78 and
+0x18. Errors contribute zero. Invalid snapshot references
are local errors. Tests cover a truncated edge, skipped lookup,
floor threshold, overflow and saturation.

## Limits

No byte equality, masks, new window or gate requested. Synthetic
rows only. Outer address resolution, native deque search identity
and base valuation remain open. Next trace the base word supplied
through 0x3beb980.
