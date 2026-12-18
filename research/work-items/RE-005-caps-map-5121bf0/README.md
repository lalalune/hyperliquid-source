# RE-005 #3912 · setOpenInterestCaps compact JSON at 0x5121bf0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire call. Allocate the Serde instance to foundation /
vendored-crates as in [the related Hip3 packet](../RE-005-i3912-pretty-vote-variants/).
Source baseline accd9dbfc8 plus the [jj control](../RE-005-tagged-jj-51215f0/).
Bounded question: what explains the five missing bytes in this map writer?

## Evidence

All addresses are ELF VAs. In the Hip3DeployAction FDE starting
at 0x519c740, the call at 0x519cf88 follows a reference to the
19 bytes setOpenInterestCaps at 0x91e7d9. It reaches the complete
.text FDE [0x5121bf0, 0x5121ee5). The unlinked writer symbol follows
from the PLT32 relocation at this site in the matching caller.
Both caller candidates pass the fixed-byte, jump table and literal
checks. Their writer sizes distinguish compact from pretty.

The compact writer calls the tag entry at 0x509a2b0, escapes the
variant via 0x50a3510 and constructs an iterator for 0x50548f0
(call at 0x5121dc0). In the vector path it multiplies each index by
five then scales by eight. The bare u64 model instead scales by 32.
The collector advances by 0x28 at 0x50549cd and 0x5054a45 and uses
offset 0x18 for the second element. At 0x5054af3 and 0x5054d5b
the value tag selects between the u64 formatter at 0x50fc010 and
an immediate little-endian write of null at 0x5054b51 or 0x5054da4.

## Interpretation and comparison

This supports an optional unsigned cap and a 40-byte pair. The
scratch change from `UnvalidatedMap<Coin, u64>` to
`UnvalidatedMap<Coin, Option<u64>>` moves the short candidate
from 752 to 757 bytes. The 1,071-byte sibling fails in both builds.
The serializer and decoder crates remain unchanged. The finding
concerns this JSON path only. Type aliases, the input contract,
other encodings and the semantics of null remain open.

Two clean builds agree on the stored [code](bodies.bin) and
[census](census.json). One full writer, zero raw matches, one
relocation-qualified match. Raw comparison gives 716/757 bytes and
all 709 fixed bytes agree. Twelve 4-byte ELF relocations with addend
-4 account for the remaining fields. Each destination is checked.
Applying measured placement gives 757 equal bytes. CIE and CFI
agree, without LSDA. The replay rejects every single-byte XOR-1
change, omitted fields, truncation and extension by one byte.

The local serialize_entry has 522 bytes versus 524. The replay
checks a separate RE-002 thin-LTO instance at 0x509a2b0. Escape,
reserve and panic match outside their fields. The panic string,
source suffix and location are checked. No vtable access identified.
The 1,886-byte collector misses the 1,874-byte target, so receives
no credit. Its 27 calls in order agree with the node, including
two memcpy imports, three iterator steps at 0x5139c70, two escapes,
two u64 writes and 18 reserves. The 25 local callee bodies agree
outside their own fields. Transitive relocations, helper unwind
and whole-component identity remain open. No gate change.
Next isolate the cold empty-iterator path at 0x5054be7.

## Reproduce

From the root with fresh work directories, Linux x86-64, Python 3.12,
Capstone, pyelftools, binutils 2.42 and rustc/Cargo 1.95.0.
ThinLTO, 16 dependency units, three binary units, overflow checks,
locked RE-010 serializer graph. Static only, no linked binary execution.

```sh
d=research/work-items/RE-005-caps-map-5121bf0
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d --no-show-raw-insn --start-address=0x5121bf0 --stop-address=0x5121ee5 artifacts/node/115/hl-node
objdump -d --no-show-raw-insn --start-address=0x50548f0 --stop-address=0x5055042 artifacts/node/115/hl-node
bash research/work-items/RE-005-tagged-jj-51215f0/build.sh work/jj26
bash "$d/build.sh" work/caps26
python3 -B "$d/census.py" work/caps26/first work/caps26/second work/jj26/first >work/caps26/replay
diff -u "$d/offline.log" work/caps26/replay
```

See [offline output](offline.log). To regenerate append `--write`.
Registration uses `--register` through register_census_delta on
dep-vendored-crates-06, followed by `make catalogue`.
