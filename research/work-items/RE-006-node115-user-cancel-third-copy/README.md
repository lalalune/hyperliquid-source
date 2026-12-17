# Node 115: third copy of the per-user cancellation with a borrowed key

One function of node 115, 0x23e33b0..0x23e3674 (708 bytes), is compiled from the
unchanged source of `RE-006-i3915-borrowed-user-cancel` (MIT; rustc 1.95.0,
ThinLTO, overflow checks, its own build command). The body has the extent of
the function in the node and no differing byte outside relocation fields; 672
bytes are equal as they stand. That packet compared and registered the two
other copies, 0x58f43e0 and 0x58f49a0; this one was not compared there. This
packet adds no source.

## What the body shows

The same code as the two registered copies: the user map at book+0xe8 (tree
search over 20-byte keys, or the sorted deque through binary search), the
selector called with the value, book+0x80 and the flag, the loop over the
selected ids calling the unlink, and the optional removal of the user. The
memcmp GOT slot and the unwind PLT slot are the ones the registered copies use.

## Callees

The calls reach other functions than in 0x58f43e0. Five have the same size there;
three do not: the unlink (8,730 bytes here, 3,136 there), the removal (1,125
and 733) and the value drop (112 and 202). All eight pairs are printed in
`offline.log`. This packet shows only that the caller has the same code; it
says nothing about these callee bodies, and none of them is credited here.

## What is not established

- 7 of the 8 calls reach functions this build does not reproduce.
- Names, the selection policy and the unlink effects stay as open as in the
  source packet. Object-file comparison with masked relocation fields, no linked
  image, nothing executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test             # committed body and 7 controls
    python3 verify.py --rebuild --self-test   # also rebuilds the source packet

`offline.log` is the raw output of the second command.
