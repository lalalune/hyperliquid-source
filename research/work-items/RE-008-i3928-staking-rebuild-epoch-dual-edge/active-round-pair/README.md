# RE-008 #3928 Active round shared by the snapshot writer and validator reader

Staking, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0ded1f724c338ed96533df1948ccf178e7f1a035. Static MIT experiment
using the parent signer probe and RE-008-i3928-staking-snapshot-step-115.
Rust dependencies retain upstream licensing.

## Evidence

Change types: non-ui

Proof of change: the earlier writer record attributed the signer read
to +0x60. The separate signer probe had seven opaque intervening words.
Both callers now consume the same libty.rlib with a named live snapshot,
period, active and next, including a signer inside each cloned validator.
At ELF VA 0x36caba3 the writer compares next with round. At 0x36caeca
it conditionally copies old next to active, then at 0x36caee0 stores
the new next. Reader 0x36c8441 loads active at +0x58. Recompiling with
next retains 838 bytes but changes the load displacement to 0x60.
Names and unused payload types remain inferences.

Test results: Python 3.12.3, pyelftools 0.33, rustc 1.95.0. From repository root

~~~bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge/active-round-pair
python3 -B "$p/check.py" >work/i3928/pair.log
cmp "$p/offline.log" work/i3928/pair.log
sha256sum -c "$p/MANIFEST.sha256"
~~~

Runtime logs: offline.log retains exact commands, generated source hashes,
ELF FDE bounds, full raw object and target hex, RELA and destinations.
Two builds agreed. No captured execution. The initial combined crate at
16 CGUs gave a 1120-byte signer. Separate reader at 16 CGUs and threshold
75 gave a 521-byte iterator. Four reader CGUs reproduce both extents.

| ELF VA | Function | Raw equal | Placed | Fields |
|---|---|---:|---:|---:|
|0x36cab90|snapshot writer|1472|1564|26|
|0x36c8430|active signer|829|838|3|
|0x4551810|reader ring search|283|283|0|
|0x37c5530|reader tree iterator|537|553|4|

The reader's actual relocation symbols select both helpers. One raw and
three placement matches, 3121/3238 raw, 3238/3238 placed. No mask.
Use signed destination minus field end for each PC-relative field.
Destinations include addend adjustment, e.g. LazyLock +24 for addend 20.
Reject every one-byte destination shift, truncation and one bit per byte.

These VAs already have coverage. No registration or gate requested.
The separate compilation settings are experimental. The error drop
remains opaque in this variant. Writer map calls, lazy initializer,
vtable contents, unwind equivalence and the integrated link remain open.
Next exercise the active/next distinction across insertion and trimming
with synthetic state shared by the two Rust functions.
