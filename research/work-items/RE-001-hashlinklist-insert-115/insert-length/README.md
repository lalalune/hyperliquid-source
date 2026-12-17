# RE-001 | Which key length reaches the insert hash and log?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
PR #11195 at `400fbd17045a9fbea2a57d605173194bb999ab66` corrects
`tools/hashlinklist_insert_115.py`. The additional control in
`tests/test_hashlinklist_insert_115.py` exercises the insert caller.

## Static observations

[static.log](static.log) records ELF virtual addresses. The typeinfo
chain 0x64d2160 → 0x64d2050, 0x64d2058 → 0x974fe0 identifies
HashLinkListRep. Its vtable entry 0x64d2170 points to 0x605f700.
See the [full host](../host-605f700.objdump.txt) for intervening code.

* The host uses record + 8 and record + 13 as the start and exclusive
  limit. A high first bit leads to 0x605f76c calling 0x61bd4f0.
  Four continuations put 28 in ECX. At 0x61bd529..0x61bd530 the
  terminal shifts in EDI, merges R8D and stores a dword through RDX.
  Only the low nibble of byte five survives. A fifth continuation
  instead takes 0x61bd516 to a null return without a store.
* 0x605f771 saves the end pointer. 0x605f774 reloads EAX from the
  pre-zeroed output. 0x605f79a subtracts eight from the zero-extended
  length for the first transform. The first noncanonical slot at
  0x605f9b5 passes its returned slice to the hash at 0x605f9cf.
* Equality with a positive log threshold at 0x605fa66 branches to
  0x605fc50. The host zeroes the output and reads the prefix again.
  On the slow path 0x605fc81 calls the same decoder. 0x605fc86 loads
  EDX and 0x605fc9a zero-extends it through EAX. The slice passed to
  0x61c7e30 at 0x605fcc1 uses the full decoded length and flag 1.
  The [hex encoder](../hex-encode-61c7e30.objdump.txt) uses 0x61c7da0
  for uppercase digits. The log call at 0x605fd44 uses 0x9638e8.

## Control and limits

The prefix `88 80 80 80 70` at offset 8 yields length 8 and end
offset 13. The identity terminal sees length zero. Its hash is
0x5342c3010fe1dd04 at 0x61c3aa6, so the high half of the product
with 16 gives bucket 5. Two existing eight-byte keys put the bucket at
its log threshold. The inserted key logs as `01ABCDEF00000000`, excluding
the two trailing bytes. The old Python result, 7 × 2³² + 8, pulled those
bytes into the slice and selected empty bucket 14. [results.log](results.log)
retains that failure and the passing rerun.

The Python test composes the decoder with a decoded `Record` once for
a stable buffer. It does not simulate a second memory read. The identity
terminal and comparator are model choices. A noncanonical prefix is a
width control, with no claim about producer reachability. A failed decode
returns the starting index in Python as a sentinel. Native code returns
null. The test uses small counts only. The modeled wide threshold and
count fields remain separate from this length check. No captured code ran,
and no byte-match credit or coverage gate is requested.

## Reproduce

Run the pytest command in results.log from the repository root. For the
negative control, copy only the new test into a scratch copy of
`22a244d57fc6a9544b275b6d499c2a3e7f8a8fef`. The logs omit trailing spaces
and objdump symbol labels. The static excerpts use these commands.

```sh
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump --version | head -1
readelf --version | head -1
readelf --debug-dump=frames --wide "$elf" | grep -E ' FDE .*pc=0+(605f700|61bd4f0|61c38a0|61c7da0|61c7e30)\.'
readelf -Wr "$elf" | grep -E '^0+64d(2058|2160|2168|2170) '
for span in 974fe0:97500b 9638e8:96392e; do
    objdump -s --start-address=0x${span%:*} --stop-address=0x${span#*:} "$elf" |
        sed -n '/^ [0-9a-f]\{6\} / {s/ *$//;p;}'
done
for span in 605f732:605f7b3 61bd508:61bd531 61bd538:61bd53b \
    605f9b0:605f9d4 61c3aa0:61c3ab9 61c3b58:61c3b59 605fa0b:605fa1c \
    605fa52:605fa6c 605fc50:605fcc6 61c7da0:61c7db2 605fd30:605fd49; do
    objdump -d -w -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$elf" |
        sed -n '/^ [0-9a-f]*:/ {s/ <.*$//;s/ *$//;p;}'
done
```
