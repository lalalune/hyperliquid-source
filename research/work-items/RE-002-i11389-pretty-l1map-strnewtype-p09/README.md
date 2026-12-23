# RE-002 / #11389 (p09): serde_json pretty writer over an L1Map<String, String-newtype> iterator

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component allocation: foundation; dependency `vendored-crates` (serde_json 1.0.154, serde 1.0.229). Static analysis
only: the captured node is read, never executed. Status: partial, no gate is claimed.

**Result.** The node function at 0x2525830 (2,008 B, shape 2138e64ea5) matches a rustc 1.95.0 build of
`collect_seq(L1Map<String, Sn>::iter())` with `PrettyFormatter`, where `Sn` is a derived newtype around `String`.
Every byte outside relocation fields is equal (1,886 raw-equal bytes), and every operand binds. 1 window, newly registered
in `research/byte-windows/dep-json-pretty-l1map-strnewtype.json`. Numbers: [offline.log](offline.log).

## Observations (from the binary)

- Same writer family as [RE-002-i11389-pretty-l1map-optstr-p10](../RE-002-i11389-pretty-l1map-optstr-p10): the L1Map
  iterator arrives by value (tag 2 = ring of 0x30-byte pairs, otherwise the B-tree step 0x238b800). The key at pair + 0
  goes through the out-of-line String element writer `Compound::serialize_element` at 0x26093b0 (521 B); the value at
  pair + 0x18 is written inline as a quoted string around `format_escaped_str_contents` (0x25bf330), with no `null` path.
- Direct callers of 0x2525830: 0x2d57aa0, 0x2839e00 and 0x2624460 (a registered copy of a hip3 pretty newtype writer).
  The node type names are not known.

## Build

The harness is the optstr packet harness with one change in `main`: the first pretty user is
`L1Map<String, Sn>` instead of `L1Map<String, Option<String>>`. The optstr README already noted that this variant gives
2,008 bytes. The second user `L1Map<u32, String>` keeps the String element writer out of line and the `Stamp` user keeps
`format_escaped_str_contents` out of line; both are build devices, not claims about the node.
`rebuild.py` is the optstr script with the body pattern, label, shard and id prefix changed.

## What is and is not proven

- Proven: code outside relocation fields; 3 panic locations; 7 GOT slots; 1 constant; 19 call targets with equal code,
  including 0x26093b0 and 0x25bf330. The B-tree step is a stand-in (address checked, code not compared). Controls:
  flipped bits, shifted starts and omitted relocations are refused.
- Not proven: the node's key and value types beyond their layout and writers. Exception tables are not compared.

## Replay

```sh
p=research/work-items/RE-002-i11389-pretty-l1map-strnewtype-p09
python3 $p/rebuild.py                         # rechecks the stored record
python3 $p/rebuild.py --build $TMPDIR/rb      # fresh build; must equal the stored record
python3 tools/run_tests.py --only tests/test_json_pretty_l1map_strnewtype_p09_115.py
```

MIT licensed.
