# RE-002 · Hashbrown from zforks and vendor Wave 6

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Every remaining partial hashbrown function in these three censuses
matches its entire FDE after placing 103 references. The #8820
registry retains the original compiler bodies for all fifteen.
Three complete vendor functions are excluded.

| Source | FDEs | Fields | Before | Linked |
| --- | ---: | ---: | ---: | ---: |
| [zforks ThinLTO](../RE-002-node115-zforks-thinlto-byte-matches/) | 6 | 27 | 2,422 | 2,527 |
| [zforks Wave 4](../RE-002-node115-zforks-wave4-byte-matches/) | 4 | 23 | 2,549 | 2,633 |
| [Vendor Wave 6](../RE-002-node115-rust-vendor-wave6-census/) | 5 | 53 | 2,632 | 2,839 |
| Total | 15 | 103 | 7,603 | 7,999 |

The four locked harnesses regenerate the archived body bytes and
field layouts. The terminal symbol hash changes for Wave 6 in
this environment. The [report](linked-comparison.json) retains
both the original symbols and the rebuilt members. The symbol
prefix, full compiler bytes, relocation layout and full target
FDE are independently checked.

## Placement

The first group has three HTTP key removals and three corresponding
raw table searches. Each removal names a different search and
selects the closest key hash. The closest compatible ASCII helper
at 0x1655020 fails all three searches. Their six nearest outside
users agree on 0x2e4e5d0.

The second group includes three insertions and one contains_key
function. The nearest compatible hash, reserve and Arc drop
destinations match. The report retains the contrary nearest outside
reserve user for 0x1436070. The prior foldhash seed witnesses and
outside shuffle references give the data locations.

Vendor Wave 6 supplies four revm account drops and an h2 reserve.
The account drops use the closest compatible helper. The reserve
uses the location group of its nearest outside raw table reference.
The closest overflow reference and nearest aligned panic sequence
both predict incorrect copies. With the fifteen ranges excluded,
exactly one of seven literal copies and one of six vendor source
locations lack a reference in the LEA scan. Five other location
and literal pairs have outside panic witnesses. The two unused
candidates correctly predict the remaining pair at 0x487470 and
0x6418840.

Direct placements give 7,836 equal bytes. All 238 alternate
destinations, 103 shifts by eight and 7,999 single-bit mutations
fail. No mask applies in final comparisons. External helpers,
crate versions and complete dependency builds remain separate
questions.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. The Arch Linux OpenSSL 3.6.5 archive supplies build
headers and libraries only. Neither the node nor the harness executables run.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-forks-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/hashbrown-forks.XXXXXXXX")
git show 1342f7741e1438b828844928fe1bf71418080e0b:research/byte-windows.json > "$tmp/registry.json"
archive=/var/cache/pacman/pkg/openssl-3.6.5-1-x86_64.pkg.tar.zst
echo "be0a07ef3d8ffa878732b138e98dee26559527212cb941fc5f6c282545c787cc  $archive" | sha256sum -c -
for n in 1 2; do
    for lane in w6a w6h zf1 zf4; do
        case "$lane" in
            w6a) p=research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_alloy_revm_deep ;;
            w6h) p=research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_h2_hyper_tokio_exact ;;
            zf1) p=research/work-items/RE-002-node115-zforks-thinlto-byte-matches/zf1 ;;
            zf4) p=research/work-items/RE-002-node115-zforks-wave4-byte-matches/w4_math_serde_rpc ;;
        esac
        root="$tmp/$lane-$n"
        mkdir -p "$root"
        bsdtar -xf "$archive" -C "$root" usr/include usr/lib
        OPENSSL_DIR="$root/usr" RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --locked --offline \
            --target x86_64-unknown-linux-gnu --manifest-path "$p/Cargo.toml" --target-dir "$root/build" -j 2
    done
    python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp" "$n"
done
```

The [offline log](offline.log) records both replays.
