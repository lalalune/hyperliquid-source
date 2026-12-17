# RE-002 · ThinLTO table capacity, clone and cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Ten partial functions from four locked Wave 2 and 3 programs
have 5,102 matching compiler bytes. Re-encoding the 49 fields in
the external slot packet and 18 fields in the constant reference
packet recovers the 5,359 matching bytes in the baseline.
The remaining 31 fields give 5,473 bytes across all ten FDEs
without masks, a net gain of 114. The [report](linked-comparison.json)
preserves all interim hashes and counts by registry ID.

## Findings and limits

* The five table initialization sites each reference the same
  empty descriptor twice. Its vector has sixteen 0xff bytes.
  Check the actual relocation addends inside each object, including
  304 and 32 on section symbols. The nearest descriptor to the
  earlier overflow marker fails. Rebuild each whole function with
  each of the 62 matching descriptors. Exactly one candidate per
  function matches the digest. All 310 trials are recorded.
* Three other callers load the control vector directly. All
  candidate empty descriptors resolve to that same vector. Use
  the independently located mallocx slot, nearest compatible
  cleanup targets and the unique four-entry jump table.
* Using the sysroot overflow location directly for the 333-byte
  with-capacity caller fails. The nearest outside literal is at
  0x602cfe. The otherwise unused vendor hashbrown 0.16.1 location
  at 0x64459f8 has the correct source coordinate.
* The 1,266-byte reserve variant calls a 428-byte capacity helper
  near its own address. The original compiler helper is 457 bytes.
  A separate caller of the reserve slot uses a 340-byte hash
  routine. That address and the nearest 362-byte compiler match
  fail here. Among the five 340-byte routines calling a 471-byte
  writer at offset 92, the nearest at 0x4e52b00 works for both
  hash calls. Neither callee gains credit.

The comparison rejects 663 alternate destinations, all 98 shifted
fields and 5,473 individual bit changes. Some choices use the target
digest. The results do not recover the complete build graph or ELF.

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
packet=research/work-items/RE-002-node115-hashbrown-thinlto-capacity-link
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
