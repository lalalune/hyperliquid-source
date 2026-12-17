# RE-002 · ThinLTO map extensions and insertions

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The W2B, SV2 and Wave 3 Matrix members cover seven complete FDEs.
The compiler bytes match at 1,760 positions. Replaying the nine
previously placed external fields raises the count to 1,796. Resolving the remaining
18 fields increases agreement by 65 bytes to all 1,861 bytes. All
27 shifted displacements, 41 alternative destinations and 1,861
single-bit changes fail. No masks remain.

## Placement evidence

* The four Extend callers agree in pairs. Their load widths or
  iterator steps distinguish 20-byte and 32-byte inputs. Match
  those widths to the [Wave 4 callers](../RE-002-node115-hashbrown-insert-link/)
  with 106-byte hash helpers. Each candidate supplies both its
  insertion address and its reserve slot. Two copies have a
  32-byte stride. Only the pair at 0x2a33940 gives both caller
  hashes. The 425-byte standalone insertion instead uses the
  other reserve slot at 0x64dfab8. Both insertions use the same
  vector address and a −5 relocation addend.
* The 669-byte insertion shares a caller with another insertion
  whose hash helper calls a 471-byte writer. Select the closest
  hash routine that calls that writer twice. A single resize
  function calls the [391-byte vendor hash](../RE-002-node115-indexmap-vendor-adjacent-link/)
  twice. Its slot is 0x64e7048. The 42-byte Arc cleanup has a
  single compatible placement and occurs twice.
* The Wave 3 wrapper's caller uses one previously linked
  [address hash](../RE-002-node115-indexmap-hash-calls-link/).
  Pair it with both [1,026-byte insertions](../RE-002-node115-indexmap-sibling-link/).
  Only 0x3ece840 reproduces the complete wrapper. The original
  27 indistinguishable compiler symbols remain ambiguous.

The [report](linked-comparison.json) records the retained fields,
candidate pairs and all final digest trials. An exploratory search
compared broader insertion and reserve candidates, nearby hashes
and the three aligned constant copies before selecting these
constraints. This is placement using target hashes. It does not
establish the unmatched helper bodies, exact source specialization
or complete ELF.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Use the two independent post-ThinLTO directories
from the [external slot replay](../RE-002-node115-thinlto-external-slots-link/README.md).
The comparison checks member SHA-256, symbol boundaries, complete
body bytes and all relocation tuples. It also re-encodes each earlier
placement from its symbol binding or constant address, verifying both
intermediate archives and the registry candidate separately.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-thinlto-inserts-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d "$PWD/work/thin-tables.XXXXXXXX")
git show 9b3363f8f6ed3930cad6e40d37522b03d433671a:research/byte-windows.json > "$tmp/registry.json"
for root in work/target/thinlto-surge work/w4/clean59
do
    python3 -B "$packet/rebuild.py" "$tmp/registry.json" \
        "$root/x86_64-unknown-linux-gnu/release/deps"
done
```

The [offline log](offline.log) records both comparisons. No target or
probe executable ran.
