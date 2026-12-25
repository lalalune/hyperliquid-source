# RE-004 #3913: 0x2bed270 is a third compiled copy of reassess_fees

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. MIT. The node is read as data,
never run. **No body is rebuilt here, no window is registered and no owner is changed.**

`RE-004-node115-fees-reassess` matches `0x54c7b10` and `0x54c6f10` (3,067 bytes each, component fees), the daily change of
the fee rates in the two state layouts. `0x2bed270` (2,610 bytes) has no window. Is it the same source?

## Observed ([facts.json](facts.json), [offline.log](offline.log))

- All 33 displacements that `0x2bed270` uses from a register other than `rsp` and `rip` occur in `0x54c7b10`. Nine of them
  (among them the chain byte +0xb9a and the dex rows +0x7c8/+0x7d0) do not occur in `0x54c6f10`: it has the first layout.
- All 8 constants that it compares, masks or multiplies with, or loads with `movabs`, occur in `0x54c7b10`. One is the
  bit mask of the perp dex ids that count on chain 2.
- Of 10 paired calls, 3 reach the same function and 7 reach two functions with equal instructions (branch targets inside
  the function and `rip` offsets taken out).
- The remaining calls differ by inlining. `0x2bed270` calls one function (`0x2d55bf0`) where the twin calls two (search and
  map), and it calls `RawTable::find` and indexmap's `Entry::or_default`, which are inlined in the twin down to
  `insert_unique`. The six offsets that only the twin has (+0x898, +0x8a0, +0x8a8 of the state, +0xa0, +0xe8, +0xf8) are
  consistent with those inlined parts.

## Inferred

The three functions come from one source; the 457 bytes are inlining. This rests on the offsets, constants and calls
above, and on reading the bodies in full. It is not a compiled match.

Copies of one source have one owner. The twins are registered under fees. The function changes the rates, the pending
credit and the date in the user entries of the fee tracker, and one sum of the spot state. That supports fees for
`0x2bed270` too. The counter-argument is that the receiver is the exchange state and that its neighbours in the
binary have Locations in `l1/src/exchange/`; no Location of its own names a file outside `l1/src/qtys/`.

## Next step

Match it from the source of `RE-004-node115-fees-reassess`: put `into_map(collect_rows(..))` in one function that is not
inlined, and give indexmap's `entry(..).or_default()` more users, so that `find` and `or_default` stay functions.

## Reproduce

```sh
p=research/work-items/RE-004-i3913-fees-reassess-third-copy
python3 -B $p/copy.py
python3 -m unittest tests.test_fees_reassess_third_copy_115
```

Controls: `0x54c6f10` and two other fees functions in the place of the copy, and one changed state offset at a time.
