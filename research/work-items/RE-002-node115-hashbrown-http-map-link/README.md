# RE-002 · Hashbrown HTTP map lookups and cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 3 network harness](../RE-002-node115-zforks-wave3-byte-matches/w3_net_async/)
produces nine unlinked templates for 22 existing FDEs. Placement
raises the raw equal count from 10,330 to 10,736 of 10,736 bytes.

| Method | FDEs | Bytes |
| --- | ---: | ---: |
| contains_key | 3 | 1,164 |
| get_mut | 6 | 2,382 |
| remove | 6 | 4,830 |
| RawTable clear | 3 | 1,308 |
| RawTable drop with Arc cleanup | 4 | 1,052 |

## Call evidence

Fifteen methods reference both HTTP scheme equality and a separate
ASCII comparison. The compiled scheme helper matches one FDE with
one GOT slot. The 288-byte ASCII helper has three compatible copies.
The Wave 3 nested hash function spans 459 bytes and has zero matching
FDEs. A separate [Wave 4](../RE-002-node115-thinlto-wave4-census/)
604-byte hash_one template has three candidates with five nested
writes each. The [comparison](linked-comparison.json) retains both
hash layouts, their digests and the placement observations.

Outside the 22 measured bodies, nine FDEs call both a candidate hash
and a candidate ASCII comparison. These form three groups. For every
measured map caller the nearest three such FDEs give the same hash
and ASCII pair. The closest hash candidate agrees in each case.
All nine witnesses use the same ASCII helper at 0x2e4e5d0. This
assignment depends on caller locality. The final operands test it.

The four Arc drops have one external drop_slow match and slot.
The cleanup panic helper has one match and slot. Named allocator,
memset and unwind symbols use the [independent import resolution](../RE-002-node115-aurora-modexp-link/rebuild.py).
All 107 compiler fields are placed. The final comparisons have no masks.
All 137 alternate destinations, 107 shifts by eight and 10,736
individual bit mutations fail. The [field report](partial-comparison.json)
retains the totals. The helper bodies are outside the count. The result
does not establish exact crate versions, a complete public graph or
whole-library equivalence.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. The first attempt with host OpenSSL headers failed
with three E0308 pointer mutability errors in openssl 0.10.73.
The cached Arch Linux OpenSSL 3.6.5 archive supplies compatible build
headers and libraries. It does not identify the node's dependencies.
Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-http-map-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/net-map.XXXXXXXX")
git show e71dd376b1d38126b8a03d2f9667946e2cb9970a:research/byte-windows.json > "$tmp/registry.json"
p=research/work-items/RE-002-node115-zforks-wave3-byte-matches/w3_net_async
target=x86_64-unknown-linux-gnu
archive=/var/cache/pacman/pkg/openssl-3.6.5-1-x86_64.pkg.tar.zst
echo "be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc  $archive" | sha256sum -c -
bsdtar -xf "$archive" -C "$tmp" usr/include usr/lib
OPENSSL_DIR="$tmp/usr" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --locked --offline \
  --target "$target" --manifest-path "$p/Cargo.toml" --target-dir "$tmp/build" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/$target/release/deps"
```

The [offline log](offline.log) records both replays.
