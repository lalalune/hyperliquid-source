# RE-007 #3916 · Position size and entry-word readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

PR #11149 at `aa3f809232a9bc21b84802f8733004e7b913e34c` identified
three reader windows. Its compiler comparison uses a stub returning no user.
This implementation targets the existing clearinghouse PositionRiskRecord
at `af203e3588faf3aa2efcb16c8a6b6f451d3f02b5`, where the readers are absent.

## Observations

[Selected instructions](static.log) use linked ELF VAs. All three readers
call 0x4716be0 with the map at +0x60. Its single-entry path compares 16+4
address bytes. The missing-user fallback 0x64fda80 relocates to 0x44e9f40.
Once initialized, its first ring has zero length. See the
[constructor trace](../../RE-001-node115-vault-weight-update/base-default/README.md).

At 0x4489629 the overflow of negating the first word selects the tree for
the 2^63 bit pattern. The tree and ring helpers compare complete unsigned
64-bit keys. Tree hits use a 64-byte stride. Ring hits wrap the logical
index and advance eight bytes past the key of a 72-byte pair.
0x446bd74 and 0x4489694 return position +0x10 or zero on a miss.
0x448a417 loads position +0x30 into RDX and sets EAX to one. A miss at
0x448a428 clears EAX. The word is returned unchanged even when zero.

The [existing position evidence](../../risk-position-family-115/README.md)
supports the signed size interpretation. The second reader preserves all
bits of the field named entry_ntl in the local record. Ring keys must be
unique and logically sorted. The outer BTreeMap models valid user lookup.
Native hash probing, corrupted containers, initialization races, caller
reachability, binary equivalence and complete risk behavior remain open.

## Offline checks

From the repository root with the #115 artifact and FDE index available,
verify the hashes, inspect the windows and run the integration test.

```sh
p=research/work-items/RE-007-node115-position-margin-paths/position-readers
(cd "$p" && sha256sum -c MANIFEST.sha256)
b=artifacts/node/115/hl-node
sha256sum "$b"
readelf -rW "$b" | grep '00000000064fda80 '
for a in 446bcd0 44895f0 448a370 4716be0 44e9f40 35be560 455cb20; do
    end=$(awk -v a=0x"$a" '$1==a {print $2}' work/index/node-115-fde.tsv)
    objdump -wd -Mintel --start-address=0x"$a" --stop-address="$end" "$b" |
        sed -En '/^ [0-9a-f]+:/ {s/ <.*//;s/[[:space:]]+/ /g;p;}'
done
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml --test position_readers
```

[Selected test output](tests.log) includes the baseline missing API,
four scratch-only corruptions and the passing implementation. The controls
reduce the key modulo 10,000, omit a present zero, force the size to zero,
or substitute the balance for the size. No captured execution or byte masks.
