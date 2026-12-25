# RE-002 / #11389 (p09): serde_json pretty writer over an L1Map<String, Option<u64>> iterator

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component allocation: foundation; dependency `vendored-crates` (serde_json 1.0.154, serde 1.0.229, itoa 1.0.11).
Static analysis only: the captured node is read, never executed. Status: partial, no gate is claimed.

**Result.** The node function at 0x253e360 (2,043 B, shape ac33eced47) matches a rustc 1.95.0 build of
`collect_seq(L1Map<String, Option<u64>>::iter())` with `PrettyFormatter`. Every byte outside relocation fields is equal
(1,917 raw-equal bytes), and every operand binds. 1 window, newly registered in
`research/byte-windows/dep-json-pretty-l1map-optu64.json`. Numbers: [offline.log](offline.log).

## Observations (from the binary)

- Same writer family as [RE-002-i11389-pretty-l1map-strnewtype-p09](../RE-002-i11389-pretty-l1map-strnewtype-p09): the
  L1Map iterator arrives by value (tag 2 = ring of 0x30-byte pairs, otherwise the B-tree step 0x238c050). The key goes
  through the out-of-line String element writer `Compound::serialize_element` at 0x26093b0.
- The value is an `Option<u64>`: a tag test, `null` for None, and for Some a call of the itoa u64 writer at 0x25fba40
  (registered by RE-008) with a stack buffer, followed by an inline copy into the output Vec.
- One direct caller, 0x261d540 (not registered; its node type is not known).

## Build

The harness is the strnewtype packet harness with a new `main`: the pretty `L1Map<String, Option<u64>>` user, the
`L1Map<u32, String>` and `Stamp` users of that packet (they keep 0x26093b0 and `format_escaped_str_contents` out of
line), and three compact u64 users (`Vec<u64>`, `Vec<Option<u64>>`, `Vec<(u64, u64)>` through `serde_json::to_vec`).
The compact users give the itoa writer more callers, so it stays out of line while the pretty `write_u64` is inlined,
as in the node. They are build devices, not claims about the node.

Control (`control.py`, logged): with the same three users written through `to_vec_pretty`, the pretty `write_u64`
itself is kept out of line and the writer is 1,992 B instead of 2,043 B.

## What is and is not proven

- Proven: code outside relocation fields; 3 panic locations; 8 GOT slots; 1 constant; 19 call targets with equal code,
  including 0x26093b0 and the itoa writer 0x25fba40. The B-tree step is a stand-in (address checked, code not compared).
  Controls: flipped bits, shifted starts and omitted relocations are refused.
- Not proven: the node's key and value types beyond their layout and writers. Exception tables are not compared.

## Replay

```sh
p=research/work-items/RE-002-i11389-pretty-l1map-optu64-p09
python3 $p/rebuild.py                         # rechecks the stored record
python3 $p/rebuild.py --build $TMPDIR/rb      # fresh build; must equal the stored record
python3 $p/control.py $TMPDIR/ctl             # control build: 1,992 B
python3 tools/run_tests.py --only tests/test_json_pretty_l1map_optu64_p09_115.py
```

MIT licensed.
