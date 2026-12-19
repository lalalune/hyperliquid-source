# RE-001 #3906 · Account clone shared by two lazy L1Map entries

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source revision 46381636e50ceee19f5fe5f5b00cd6793df2e06d. Foundation
caller investigation. The one new window follows the fees ownership of
[the perp default](../RE-004-node115-defaults-and-chain-next/) at 0x44e9f40.
Can a single derived Clone account for the values inserted on both misses?

## Evidence

All addresses are ELF VAs. In [the backstop path](../RE-007-node115-notional-consumer/backstop-residual/),
the FDE [0x4473d10, 0x44770e5) has two calls to 0x3cce350 at
0x4474f28 and 0x447501a. The next calls at 0x4474f3d and 0x4475031
reach 0x3f198e0 and 0x3f19270 respectively. The first entry reads
20 bytes from RDX and the second from RDX+56. Both skip construction
on tag one. On a miss each calls 0x4716be0 on RSI+96, checks the
lazy default at 0x64fda80 even on a successful lookup, selects the
returned pointer when nonnull and calls the same function at 0x3f47190
(from 0x3f19968 and 0x3f192f9). The tree and deque insertion calls
reach 0x370b570 and 0x4548610. The owner reads and updates the word
at returned address +72. The lazy cell initializer resolves to 0x44e9f40.

The shared function occupies [0x3f47190, 0x3f47358). The first map
starts at zero, followed by a word at +32. The second starts at +40.
Both test for the high-bit sentinel, then for zero length before using
the tree root. Nonempty trees with absent roots reach the same panic
Location at 0x646f278. Its relocated filename and line 306 column 46
match the Rust alloc BTreeMap clone site. The compact paths transfer
control to clones for 72-byte and 24-byte rows. The output copies
the separate word at +72, three words at +80 and twelve bytes at +104.
The second map's unwind path drops the first group via 0x3f401a0.

## Implementation and comparison

[model.rs](model.rs) uses the repository L1Map and two wrappers.
The balance, positions and day names are inferences from the default,
caller and [account reader](../RE-001-node115-state-json-readers/).
Word arrays represent the two row payloads. Neither exact field types
nor original declaration order are established. [lazy.rs](lazy.rs)
keeps two independent closure users of the derived method. Its linear
lookup stands in for an IndexMap call. The comparison covers the clone
only. Rustc produces a 456-byte STT_FUNC with 414 raw equal bytes and
412/412 equal outside eleven four-byte fields. Applying the checked
PC32, PLT32 and GOTPCREL bindings accounts for all 456 bytes. This
tests observed placement and does not predict the final link.

[census.json](census.json) retains the raw target, object operands,
exact offsets and bindings, twelve decoded calls, slot addends, resume
import, CFI and LSDA. The 32-byte CIE and 68-byte FDE agree after
placement. The 48-byte exception table agrees directly. No vtable
operand occurs in the clone. The four other full FDEs matching outside
fields are excluded. In particular 0x44e8ae0 calls 0x44e2dd0 for
cleanup. The other three differ at multiple destinations.

Removing the Days wrapper leaves the extent and field positions
unchanged but breaks 14 non-field bytes starting at +142. The checker
also rejects truncation, extension, a one-byte shift, one flipped bit
at every offset and wrong symbol, kind and addend for each field.
Independent Rust tests exercise both empty trees, 0/1/64/65-element
combinations, clone independence and offsets. No captured code runs.

## Reproduce

From the repository root on Linux x86-64 with Python, Capstone,
pyelftools and rustc +1.95.0. Rustc builds the model rlib and downstream
objects twice with overflow checks and opt-level 3, using four codegen
units downstream. No external Cargo dependencies. Object-only builds
and tests use temporary directories under work/. [offline.log](offline.log)
records the commands and hashes. The first archive used census.py --save
and register.py --write. The latter uses the repository census registrar.

```sh
p=research/work-items/RE-001-node115-l1map-account-clone
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
for pair in '4473d10 44770e5' '3f19270 3f194b5' '3f198e0 3f19b24' '3f47190 3f47358'; do
  set -- $pair
  objdump -d -M intel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
```

## Remaining gaps

The tree helpers give 1040/1114 and 946/905 object/target bytes, the
deque helpers 1212/1499 and 1147/920, and cleanup 46/171. The two
entries give 606/581 and 605/580. All seven comparisons remain open
in this build. The archive preserves both sides. No credit for helpers,
callers, other copies, transitive calls or global data. No gate change.
Next isolate why the Rust entries copy the unused portion of the
vacant entry before calling the lookup.
