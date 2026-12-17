# RE-002 · Hashbrown reserve and drop in the Wave 3 codec harness

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 3 codec harness](../RE-002-node115-zforks-wave3-byte-matches/w3_sys_codec/)
rebuilds two templates spanning three existing FDEs. Placing all
22 fields raises the equal count from 2,763 to 2,851 of 2,851 bytes.

| Start | Method | Before | After |
| --- | --- | ---: | ---: |
| 0x1552db0 | RawTable drop | 251 | 259 |
| 0x4efc300 | RawTable reserve_rehash | 1,256 | 1,296 |
| 0x4efe160 | RawTable reserve_rehash | 1,256 | 1,296 |

The drop also matches 0x5cc1b00, already [linked](../RE-002-node115-sysinfo-hashbrown-link/)
and excluded. Both allocation release calls have named imports.
The reserve template has two calls to the same compiled hash
function. Its 343 bytes fail to match any target FDE. Two other
archived hash_one templates of 404 and 325 bytes each admit one
candidate. A distinct indirect caller outside each measured function
has only one direct call before invoking reserve. This selects
the hash function independently for each copy.

| Reserve | Outside caller | Indirect slot | Earlier hash |
| --- | --- | --- | --- |
| 0x4efc300 | 0x4ef7fb0 | 0x64eba08 | 0x4e527a0 |
| 0x4efe160 | 0x4ef8440 | 0x64eba18 | 0x4e52940 |

The compiled 457-byte capacity constructor matches 0x5cc1dd0.
For both reserves the nearest three other constructor calls use
0x4ef94a0, the closest candidate and an already linked 428-byte
variant. The transfer bytes test this locality inference.
The [earlier panic analysis](../RE-002-node115-hashbrown-alloy-link/)
selects one of seven message copies by outside references with the
`/rust/deps/hashbrown-0.16.1/src/raw/mod.rs` line 37, column 40
descriptor. The repeated vector of sixteen 0x80 bytes is unique.

The [comparison](linked-comparison.json) records assignments and
30 rejected destinations. All 22 shifts by eight and 2,851 individual
bit mutations fail. Final comparisons use no masks. Helpers are
outside the count. The results do not establish the original types,
a full dependency graph or equivalence of the entire library.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. The Arch Linux OpenSSL 3.6.5 archive supplies build
headers and libraries only. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-codec-reserve-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/sys-codec.XXXXXXXX")
git show e71dd376b1d38126b8a03d2f9667946e2cb9970a:research/byte-windows.json > "$tmp/registry.json"
p=research/work-items/RE-002-node115-zforks-wave3-byte-matches/w3_sys_codec
target=x86_64-unknown-linux-gnu
archive=/var/cache/pacman/pkg/openssl-3.6.5-1-x86_64.pkg.tar.zst
echo "be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc  $archive" | sha256sum -c -
bsdtar -xf "$archive" -C "$tmp" usr/include usr/lib
OPENSSL_DIR="$tmp/usr" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --locked --offline \
  --target "$target" --manifest-path "$p/Cargo.toml" --target-dir "$tmp/build" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/$target/release/deps"
```

The [offline log](offline.log) records both replays.
