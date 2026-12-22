# RE-001 #3906 · Perp asset rows collected into L1Map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3990b43c7b. Does the [encoded asset iterator](../RE-004-i3908-b4-order-and-position-values/)
reproduce its consuming collection using the [generic map model](../RE-001-vote-map-3bcbb10/lib.rs)?

## Observations

The caller at 0x44789d0 reaches e8 fb 3c 75 ff at 0x4478a10 before
the configuration test at 0x4478a15 and the [second builder](../RE-001-node115-l1map-asset-rows/)
at 0x4478aa4. The first call selects FDE 0x1240d40 covering
[0x3bcc710, 0x3bcc837). Its vector producer at 0x3dafb40 has a
checked multiply by 10000 and checked addition. The collector tests
length against 2 at 0x3bcc736 and against 21 at 0x3bcc7dd. The small
sort at 0x43734f0 compares words at offsets 0 and -40. The general
sort uses 0x64e9430 to reach 0x36fec50. After 0x3d9a700, the comparison
at 0x3bcc759 selects a deque up to 64 and tree construction above 64.
The cleanup blocks call 0x3cfdc40 and 0x3cf9de0. They share a panic
slot at 0x64df4c0 resolving to 0x1680cab. Resume uses 0x63f0a50.

## Comparison and limits

[build.sh](build.sh) specializes the MIT conversion with the mapped
range from the earlier probe. The model sorts by encoded asset and
retains the later row on duplicates. Each row carries 32 bytes after
the key. Consecutive indices give distinct keys on successful arithmetic.
The nested vector, word and element destructor are stand-ins. The
complete collector alone cannot establish their types.

Two fresh builds give the same 295-byte STT_FUNC. 257 bytes agree raw.
All 251 bytes outside eleven four-byte PLT32 and GOTPCREL operands
agree. The fields have addend -4 and are checked against decoded calls,
symbol roles and destination addresses. CFI agrees allowing placed
references and alignment nops. Both FDE records occupy 48 bytes. The
56-byte LSDA at 0x2f6514 agrees exactly.

The 337-byte vector producer and 191-byte insertion sort agree outside
their own fields. The other six comparisons miss in extent (compiled
vs target). Deduplication gives 400 vs 699, tree conversion 401 vs 453,
shrink 371 vs 362, general sort 284 vs 322, deque drop 94 vs 205 and
vector drop 192 vs 94. Resolving the nested destructor in 0x3d9a700
would constrain the model further. No helper, caller or twin credit.
Deeper call bindings, data, vtables and linked identity remain open.
No gate change.

## Controls and replay

The 8- and 4-unit controls yield 1222 and 474 bytes. The 16-unit
comparison rejects short, long and shifted windows, a bit change at
each byte and redirection from the sort slot to its contents.
[census.json](census.json) retains target bytes, control bodies, call
and unwind records and helper hashes. [bodies.bin](bodies.bin) holds
the unlinked body. [offline.log](offline.log) records compiler and
source hashes. Use fresh directory names at the repository root.

```sh
p=research/work-items/RE-001-perp-rows-3bcc710
bash "$p/build.sh" perp89a
bash "$p/build.sh" perp89b
rustc +1.95.0 -Vv
sha256sum "$p"/{build.sh,census.py} research/work-items/RE-001-vote-map-3bcbb10/{lib.rs,driver.rs} research/work-items/RE-004-i3908-b4-order-and-position-values/harness/l1/src/assets.rs research/work-items/RE-001-parallel-map-3c6d480/census.py research/work-items/RE-001-node115-l1map-sampler/jem.rs
python3 -B "$p/census.py" work/perp89a work/perp89b
objdump -d -Mintel --start-address=0x3bcc710 --stop-address=0x3bcc837 artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial generation append `--write` to the census command, then
run `python3 -B "$p/register.py"` on the unregistered tree followed
by `make catalogue`.
