# RE-010 #3925 · Duplicate child through the assertion and caller LSDA

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e84f8a6f4da94d75dc35f70c4104cc61f058cb8b. MIT. Static only.

## Reproduce

From repository root with Python 3.12.3, GNU binutils 2.42 and rustc
1.95.0. Two identical standalone Rust reclaim builds, no Cargo required.

```sh
d=research/work-items/RE-001-i3925-subaccount-create-ownership/duplicate-unwind
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/run.sh" | cmp - "$d/offline.log"
```

## Evidence

The parent cleanup test injected failures. reverse-reclaim-owner stopped
at ELF VA 0x366ac25. Here the [trace](trace.py) continues the displaced
duplicate on the same heap. See [raw results](offline.log) for FDE bounds,
relocations, table bytes, arguments, queries and disassembly.

At 0x366ac38 the assertion passes 85 bytes and sub_account.rs:75:13.
Following both registered core bodies at 0x1680e60 and 0x1680e80 yields
a pointer to the message and tagged length 171. The descriptor includes
the Location and bytes 01 00. At 0x5c826d7 the first two words have been
copied next to a pointer back to the descriptor for 0x5c78380.

On modeled unwind, the creation LSDA selects 0x366ac71. Capacities
0, 1 and 97 give zero, one and one label release calls respectively.
The exception reaches _Unwind_Resume with the same synthetic pointer.
All three heap snapshots agree before and after, with the replacement
still visible via both readers. Caller 0x285cbb8 is inside
[0x285c7e0,0x285cc16), landing offset zero. Only the following interval
selects 0x285d17d. Thus neither this local cleanup nor that caller has
a demonstrated reverse-index restore on this edge.

## Limits

Three byte mutations rejected (tag, flags, release branch). No masks.
Fixed hash and fixture assumptions from reverse-reclaim-owner apply.
Synthetic landing registers and allocation hook, no native exception
delivery, panic policy, allocator effects or outer rollback inferred.
No new compiled comparison, registration or gate. Next check when
the caller assumes responsibility for the successful returned label.
