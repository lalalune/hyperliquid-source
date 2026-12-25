# RE-008 #3926 · Ordered vote keys through stable sort

Consensus vote collection and rust-core dependency, Linux x86-64
node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2e0ef8ef9cdfed1df3ffcb764098c5c2a1e83f87. MIT replay and
boundary tests. Rust sysroot MIT OR Apache-2.0.

## Reproduce

From repository root on Linux x86-64 with work/ present

```sh
d=research/work-items/RE-008-node115-checked-selected-fold/vote-sort
python3 "$d/replay.py" >work/isort3926.log
diff -u "$d/offline.log" work/isort3926.log
```

Uses vote-growth staticlib preparation unchanged (rustc 1.95.0,
-O, overflow checks, PIC, five CGUs, ThinLTO import limit 70),
Python 3.12.3 and binutils 2.42. Only host tests run. The added
test enters the temporary module after the comparison builds.

## Evidence

Change types: non-ui

Proof of change: vote-collector stopped at the driftsort slot.
The relocation at 0x451dcc3 names the same symbol as the compiled
326-byte entry. RELATIVE at 0x64e9420 points to 0x36fe7d0.
At 0x36fe810 the scratch count is compared to 205. The stack holds
204 keys of 20 bytes. Larger requests use je_malloc. The count
is max(ceil(n/2), min(n,400000)). At 0x36fe87f a count below
65 sets the fifth argument to drift. Its four observed quicksort
calls use 0x64e9cb0, resolving to 0x42e7eb0. That function compares
length with 33 at 0x42e7ecf and calls the small helper at 0x42e7ef0.
The latter uses seven memcmp fields. The log retains the recursion
and drift fallback calls as well.

| ELF VA | raw equal | outside fields | resolved |
|---|---:|---:|---:|
|0x451db50|389|389|425/425|
|0x436ebb0|234|234|238/238|
|0x36fe7d0|295|294|326/326|
|0x43893e0|1731|1731|1771/1771|

Runtime logs: [offline.log](offline.log) contains FDEs, complete bytes,
input hashes, relocations and controls. Text file offsets subtract
4096. Resolve the 28 recorded four-byte fields as destination minus
field VA minus four. No residual masks. Each entry and field bit
flip failed equality. The quicksort tail independently binds the
nine bytes at 0x7c95f1 and two 24-byte Location records at 0x64840d0
and 0x64840e8 (file offsets subtract 8192), including both RELATIVE
references to the same 95-byte path at 0x440d59, lines 77 and 71.

Test results: two identical objects, 2760 resolved bytes including
the previous collector and insertion helper. Six host tests passed,
including map projection and interleaved set input at 0, 1 and both
sides of the 21, 33, 65 and 205 thresholds. Repeat log identical.

## Limits and controller handoff

These calls connect existing node115-coll-w12-36fe7d0 and
node115-coll-w12-43893e0 windows to vote keys. No additional
registration or gate. The intervening functions have target edges
only in this build. Drift at 0x3e33fd0 measures 1747 versus 1763
target bytes. Quicksort measures 1463 on both sides but differs
at +0xda (0x36 versus 0x3e). Neither counts. Allocator internals,
exception tables and complete consensus identity remain open.
Next compare pivot selection and the recursive median at 0x435cfa0.
