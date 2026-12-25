# RE-011 #3917: where the relocation fields of bridge functions lead

Component `bridge`, issue #3917. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.

A match outside relocation fields leaves the destination of every field open. The packets of the windows record many destinations in
different forms. This one asks a single question for the 139 counted functions (of 371) whose objects
the packets' own builds give: is the thing that the compiled function refers to also at the #115 destination?

[destinations.tsv](destinations.tsv) has one row per field, 1,485 in all:

| Result | Fields | Meaning |
| --- | ---: | --- |
| equal | 788 | the function or data object of the same build has the same bytes outside its own relocations at the #115 address |
| callee | 522 | the function of the build at this field has other bytes than the #115 function. 247 pairs of symbol and address |
| undefined | 133 | the harness declares the function without a body, or it is an import |
| different | 42 | data differs, in 14 functions |

In 18 functions every field is equal.

## Reading

- **callee** says something about a harness, not about the bridge function: most are stand-ins, allocator entries and
  library functions of another build. The #115 function at each of these addresses has a window from another packet. The
  [call targets](../RE-011-i3917-bridge-call-targets/) show that for all but `0x514ef40`.
- **different** is mostly one harness body that is equal to several #115 functions, such as the same writer with another
  field name. The rest are panic Locations and vtables of stand-in types.

## Reproduce

```sh
D=research/work-items/RE-011-i3917-bridge-relocation-destinations
python3 -B $D/destinations.py                # no build: decodes every instruction again and checks its destination
python3 -B $D/destinations.py work/objects   # objects/<packet> from keep.py; needs the code scan of RE-002-node115-data-objects
```

## Limits

- 232 counted functions are not in the table, because their packets keep no ELF object with a symbol of the same size and bytes.
- **callee** and **undefined** rows need a check by role: the name of the symbol against the window at the address. This was read
  for the most frequent pairs only.
