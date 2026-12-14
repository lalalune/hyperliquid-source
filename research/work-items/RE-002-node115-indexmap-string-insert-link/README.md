# RE-002 · IndexMap string insertion adapters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two existing [Wave 4](../RE-002-node115-thinlto-wave4-census/) FDEs
agree on all 950 bytes after placing ten fields, up from 910 bytes.
Only the 475-byte adapters are counted.

| Start | SipHash destination, both calls | IndexMapCore destination |
| --- | --- | --- |
| 0x1570d50 | 0x15709f0 | 0x1553a90 |
| 0x2b6cb40 | 0x2b41610 | 0x26f3fc0 |

## Evidence

The [report](linked-comparison.json) preserves all seven byte-identical
public IndexMap 2.10.0 adapter candidates. Each references two 16-byte
constants with unique matches in the ELF and two instances of the same
SipHash write. All 16 compatible SipHash copies agree byte for byte
with the compiler helper. The three nearest distinct outside users agree
on a target for each adapter.

The compiler core variants all use a 104-byte allocation layout twice.
The adapters move a string-sized key and a 72-byte payload. Together
with the stored hash, these are compatible with the 104-byte bucket
in a separate 1,648-byte [Wave 5](../RE-002-node115-rust-vendor-wave5-census/)
core template. Searching every equal-length FDE while skipping only
its compiler fields gives precisely the three historic copies. Under
a locality hypothesis all outside callers of each adapter and the
adapter itself choose the same closest copy. Both measured FDEs are
excluded from the outside search.

The original Rust payload type remains unknown. None of the seven
compiler core variants has the 1,648-byte extent. This packet verifies
the adapter transfers, leaving core placement to separate analysis.
The final adapter comparison has no masks. All 64 alternate destinations,
ten shifts by eight and 950 single-bit changes fail. The
[field report](partial-comparison.json) has no unresolved entries.

## Offline replay

Use the [IndexMap version procedure](../RE-002-node115-indexmap-version-link/README.md#replay)
through the locked build with Rust 1.95.0, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Keep its shell variables. Run once per fresh root.
Select the library build containing the 2.10.0 source marker to avoid
any stale 2.7.1 objects. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-string-insert-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
git show e71dd376b1d38126b8a03d2f9667946e2cb9970a:research/byte-windows.json > "$tmp/map-registry.json"
deps="$tmp/build/$target/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/map-registry.json" "$vd" "$tmp/harness" "$archives" "$deps"
```

The [offline log](offline.log) covers both reruns.
