# RE-011 #3917: unwind and exception records of the remaining bridge functions

Component `bridge`, issue #3917. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.

The inventory counts 370 bridge functions. For 328 of them an earlier comparison already showed equal records
([bulk](../RE-002-node115-unwind-comparison/), [bridge objects](../RE-011-i3917-bridge-unwind-objects/)). This packet
adds 14 of the other 42. **342 of 370 now have an equal CIE, equal CFA instructions and an equal call-site table** (start, length,
landing pad, action). [open.tsv](open.tsv) lists the other 28 (18,633 bytes): their packets keep no object that the tool can read.

## Finding: two signing steps released a value in another way

`0x44d69f0` (validator set signature) and `0x44d7210` (withdrawal signature) matched #115 in every byte outside relocations, but
not in their exception records. One call differed in each: the drop of the request after it was encoded (`+812`, `+302`). In #115
an unwind out of that drop also frees the encoded payload. In our source it did not.

The cause was the source form. A block `{ let request = ..; payload(&request, chain) }` drops the request while the result is on its
way out, and Rust then does not free the result. With `payload(&Request { .. }, chain)` in one `let` statement
the payload already belongs to its variable. Both probes now have this form. Their code bytes did not change and all records are equal.
So equal code outside relocations does not show equal exception paths.

## Reproduce

```sh
P=research/work-items/RE-011-i3917-bridge-unwind-rest
python3 -B $P/rest.py          # no build: the #115 side and the open list
K=research/work-items/RE-011-i3917-bridge-unwind-objects/keep.py
python3 -B $K work/keep work/objects/<packet> research/work-items/<packet>/verify.py   # for each packet named in records.json
python3 -B $P/rest.py work/objects --write
```

## Limits

- The type table behind the call sites is not compared, nor is the personality slot of the CIE by address.
- The 14 pairs come from equal bytes outside relocations at a registered window, not from names.
