# RE-004 #3913 MessagePack referrer map result

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8eca1a963a with the preceding [row results](../RE-004-fees-referrer-results/).
Static comparison of one rust-core specialization. No first-party credit.

## Observations

The indexed caller at ELF VA 0x33c4ad0 calls [0x30134a0, 0x30135a9)
at 0x33c5298, 0x33c52c9 and 0x33c52d6. The first byte selects the
success and error arms. The success arm checks the word at +8 against
the high-bit sentinel by negating it and testing overflow. One path
calls 0x458fc90 then releases a buffer with capacity multiplied by
104. The other constructs an iterator on the stack for 0x393c690.
On error, the byte at +8 indexes a seven-word signed relative table at
0x6575ec. Tags 0 and 1 select +50 and pass the pointer at object
offset 16 to 0x3025e80. Tags 2 through 4 select +223 and tags 5 and 6
select +144. The cleanup path reaches the allocator slot 0x64df4a0
and the unwind PLT entry 0x63f0a50.

## Inference and comparison

The [projection](roots.rs) retains consuming operations on a deque and
a B-tree of 20-byte keys and 80-byte Referrer values plus the B-tree
iterator destructor. This changes inlining of the map cleanup in the
prior row-result model. The positive build emits a 265-byte STT_FUNC
matching the full FDE. With these additional consumers omitted, it
emits 171 bytes. The test uses both representations, including empty
and partially consumed maps, and malformed MessagePack strings. Exact
domain types, the parent decoder and the map transition rule remain open.

Two rustc 1.95.0 builds use the locked token writer dependencies, 16
codegen units, ThinLTO import limit 100 and overflow checks. There are
239 equal unlinked bytes. Replaying seven PC32, PLT32 and GOTPCREL
fields using S + A - P matches all 265 bytes. No other masks. The
[census](census.py) checks each of the seven table words separately,
the allocator relocation, unwind import, CIE, FDE and LSDA. There are
no vtable references. It rejects shifts of either sign by one byte,
each displaced binding and table entry, and all 2,120 single-bit
mutations. Only one indexed extent matches outside the relocation fields.

IO cleanup 0x3025e80 also places, 189/209 raw, already counted.
The deque and iterator drops emit 2,061 versus 825 bytes at 0x458fc90
and 985 versus 1,001 at 0x393c690. The [records](census.json) retain
both failures. Separate placements in other builds do not establish
a single linked image. Helper internals, whole-ELF identity and the
full fees denominator remain open.

## Reproduce

From the repository root with locked dependencies cached, run

```sh
p=research/work-items/RE-004-fees-referrer-map-result
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_fee_referrer_state_115.py tests/test_fee_state_visitors_115.py
```

To generate from an unregistered checkout, run the build, then
`python3 -B "$p/census.py" --write`, `python3 -B "$p/register.py"`,
stage the packet and registry, and run `make catalogue`. The only
stored body is the unlinked Result specialization.
