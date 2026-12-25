# RE-012 #3927, dec24 wave 35: alert on validator to signer changes (1 FDE, 1,458 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run, and sends nothing.
- Result: `0x5a70660` (node-runtime, source location `node/src/node.rs`, 1,458 bytes) equals the compiled
  `firewall_alert` outside the relocation fields, over its complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives
  `equal`.

## Observed

1. Nothing happens unless the count at node `+0x28` is a multiple of 10,000, the byte at node `+0xb9a` is 3, and the first
   byte of the second argument is 0.
2. Lock scope `0x4f18290` runs a closure under the label `firewall_ips_alert`. The lock is at `+0x130` of the shared part.
3. The map at `+0x10` of the third argument (20-byte keys and values) is copied: `0x5b968e0` collects its rows and
   `0x4dbfe90` makes a map of them.
4. The users in the set at node `+0xdb8` are looked up with `signer_of` through the closure `0x5a321c0`. Users without a
   signer are left out (`0x5ba2240`, `0x4dbfe90`).
5. `0x4d56400` collects a third map from the keys of both maps, one after the other, with two optional values for each key.
6. With two or more rows in it, the critical message `unexpected validator and signer changes: {:?}` is written by
   `0x150b310`. One changed key alone gives no message. The text goes through the display type at `0x582a220`, whose limit
   is 10,000.

[An earlier packet](../RE-001-node115-firewall-alert-cadence/) established the three conditions and the threshold.

## What the bytes required

- Copying the map and looking up the signers are functions in another module than the alert; the difference of the two maps
  is `#[inline]`, and so is `L1Map::iter`. Written inside the alert, the tree iterators take another shape.
- The difference walks the keys of both maps, not the rows. With rows one tree flag is stored from another register.
- The options of the message are passed by value and hold six separate flags.
- The label of the lock ends before the maps are made; the four values share one stack slot.

## Inferred, not established

- All names, and which rows step 5 keeps. That is decided in the callee `0x5b9b0f0`, which is not compared; the harness
  keeps keys whose two values differ.
- What the closure in step 2 does, the type behind the second argument `+0x1`, and the last argument, which is only passed on.
- The callees are stand-ins or generic code of the harness. Their bodies are not compared here.
- A second user of the lock (`other`) is only in the harness. Sixteen codegen units are used.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, the address of `_rjem_sdallocx` and
`_Unwind_Resume`, and the texts in the target. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.
