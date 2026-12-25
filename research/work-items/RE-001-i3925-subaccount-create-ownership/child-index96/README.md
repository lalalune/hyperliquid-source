# RE-010 #3925 · Child entry at handler state +0x968

Vaults, Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference 2b4d0d613289fd0187c5c37833b3babaa7edef66. MIT.

## Reproduce

From repository root with Python 3.12.3, rustc 1.95.0 and binutils 2.42.

```sh
q=research/work-items/RE-001-i3925-subaccount-create-ownership/child-index96
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | cmp - "$q/offline.log"
```

## Evidence

[Caller handoff](../caller-handoff/) hooked the first index as vacant.
[Replay](follow.py) begins at ELF VA 0x285d01d with the same child at
rsp+32 as [the settings pair](../settings-live-pair/). At 0x285d070
the handler calls 0x26fe6d0 on state+0x980. A matching seven-bit control
selects an index qword at ctrl-8*(bucket+1). The lookup checks length,
multiplies by 3 then shifts left 5, and compares 16+4 bytes at +72.
It returns ctrl-8*bucket on hit, zero on miss. At 0x285d0bd the handler
calls 0x26f6bd0. Its occupied arm reads the index at returned pointer
minus eight. Both paths yield rows+96*index+8 at 0x285d0c2.

On miss, the append writes the supplied hash at +0, zeroes +8..55,
stores 0xf6401a at +56 as a qword, zeroes +64..68, writes 2 at +69,
zero at +70 and the child at +72..91. Bytes 71 and 92..95 retain cd.
These are observed initial bytes. Business meaning remains unresolved.
[Log](offline.log) records FDE bounds, focused bytes and start bucket,
row count, hit index (-1 for miss), returned offset and whole selected row.

## Implementation and comparison

[Independent Rust](row.rs) searches by key linearly and models the append.
Two optimized std-only builds agree. Check all 28 physical slots, descriptor,
reverse indices and mirrored controls with 32 buckets, starts 0/15/29/31,
and 0/1/15/16/20/27 existing rows. Collisions include a one-byte difference
at every child position. Hash output is supplied after checking the seeds and
child. Bounds is stopped at the resolved indirect call through 0x64df620.

## Results and limitations

36 hits and 24 appends passed. Four index-equals-length controls reached
0x26fe7f9 before entry with live rows and index intact. Halving lookup stride
at 0x26fe762 broke the last hit. Changing 0x26f6d70 broke the row image.
Changing 0x26f6dcc broke the result offset. Static interpretation only,
no growth, deletion, native panic or subsequent state+0x3f0 effects covered.
No compiled comparison, masks, registry or gate request. Next test the
96-byte row reserve and retry when length equals capacity.
