# RE-015 / #3921: the filtered position-row closure at 0x2c7fd80 (partial)

- Component: info-api
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: partial. This packet identifies what 0x2c7fd80..0x2c80666 (2,278 B, one FDE) is and narrows its source
  shape. It does not match: the best rebuild differs in 188 of 486 normalized instruction lines. No window is
  registered and no gate is requested.

## Observed (offline.log)

- The only references to 0x2c7fd80 are two direct calls at 0x2371089 and 0x23712df, both inside FDE
  0x2370ff0..0x23714de (1,262 B). That function is a Vec::from_iter loop: it calls an iterator next
  (0x238ddb0), passes rdx = the loaded key and rcx = a pointer to the 0x40-byte value, and retries while the
  returned tag at offset 0 is 2.
- 0x2c7fd80 reads the size at Position+0x10 first; when it is zero it stores tag 2 (None) to the output and returns.
- rsi points to a pointer to a 4-pointer capture block: [0] an enum whose tag byte 0 carries a state pointer at
  +8, [1] and [2] the second word of the resolved source (selected by that tag), [3] a 20-byte address that is copied.
- The rest of the body is position_row (matched as 0x514d080 in RE-015-node115-info-api-identity-batch-3) inlined.
- No registered window overlaps 0x2c7fd80..0x2c80666.

## Inferred

- 0x2c7fd80 is <&mut F as FnMut>::call_mut for a filter_map closure of the shape
  |(asset, p)| { if p.szi == 0 { return None } ; let mut source = match mode {..}; Some(position_row(p, asset, *user, &mut source)) },
  collected into a Vec by 0x2370ff0. The key is passed by value, so the iterator yields (usize, &Position)
  (a map before filter_map in the reproducer).
- 0x2370ff0 is std Vec::from_iter monomorphized for this iterator; it is dependency code and is not claimed here.
- Names, the mode enum and the capture order are inferred.

## Reproducer and results

harness/ is the batch-3 harness plus mylib::row::rows (the closure) and one call from mybin. rows::<2> gives the
closure its own position_row instantiation, so position_row is inlined into a separate call_mut, as in the node.
python3 reproduce.py builds each variant offline with rustc 1.95.0 and counts differing normalized lines
(relocation operands masked). The standalone position_row must stay at 0 against 0x514d080.

| Variant | 0x2c7fd80 diff lines | 0x514d080 diff lines |
| --- | ---: | ---: |
| base (map, filter_map, early return) | 193 | 0 |
| ref_key (no map; key by reference) | 195 | 0 |
| if_else | 193 | 0 |
| bool_then ((szi != 0).then(..)) | 188 | 0 |
| source_first (match before the zero test) | 209 | 0 |
| user_copy_first | 235 | 0 |
| user_by_ref (position_row takes &Address) | 183 | 175 (rejected) |

## Unresolved

- Spill placement: the node stores the size to [rsp+0x40] before the zero test; every rebuild keeps it in a register.
- The node reads the address capture twice; base reuses the first load (bool_then reproduces the double read but
  loses the select-of-offset capture load at 0x2c7fdb3..0x2c7fdd2 that base reproduces).
- Output stores group as 0x40 / 0x48+0x50 / 0x58 in the node and 0x40+0x48 / 0x50+0x58 in the rebuilds.

## Reproduce

    python3 research/work-items/RE-015-node115-info-api-position-filter-closure/callers.py
    python3 research/work-items/RE-015-node115-info-api-position-filter-closure/reproduce.py

Builds go to work/info-api-position-filter-closure/target. New code is MIT.
