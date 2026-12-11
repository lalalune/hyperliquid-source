# RE-002 · Two signed Ubuntu Noble provider sets for node #115

Two distinct sets of Ubuntu amd64 shared libraries satisfy all **498 versioned dynamic-symbol imports** of Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All **seven** resolved DSO files differ between the original Noble release and the 2025-01-01 Noble updates snapshot. The node's interpreter, SONAME and versioned symbol requirements therefore admit more than one set of runtime bytes. Identifying the historical files requires another observation such as their hashes or a pinned original image manifest.

| Static ELF measurement | Noble release | Noble updates snapshot |
| --- | ---: | ---: |
| Direct versioned imports present at requested provider | 498/498 | 498/498 |
| Direct relocation sites for those imports | 1,451 | 1,451 |
| Transitive versioned import entries present, by caller and provider | 903/903 | 902/902 |
| Required version-node entries present | 112/112 | 112/112 |
| Direct / transitive DT_NEEDED edges resolved | 7 / 12 | 7 / 12 |
| Missing versioned symbols or version nodes | 0 | 0 |

All 498 imported symbols have the same export types in both candidates. **201** have different provider-local `st_value` numbers. The only change in the transitive versioned requirement sets is that the newer `libgcc_s.so.1` no longer imports `__pthread_key_create@GLIBC_2.34` from `libc.so.6`. The [full comparison](comparison.json) records all 498 owner/name/version bindings, provider values and types, 19 edges per candidate, package pins, interpreter and SONAME symlinks and unversioned weak names. Ten weak unversioned imports in the node are outside the 498 denominator. Static export matching does not determine load bias, interposition, TLS placement, IFUNC choices or behavioral compatibility.

## DSO identity

| SONAME | Noble release SHA-256 | Noble updates SHA-256 |
| --- | --- | --- |
| `ld-linux-x86-64.so.2` | `1d7133d7b9f94465978b2ae8d21ca3751c8dfaaecaa2d462aeaf1ec50e5c3a90` | `854a9eb45875e00f48e1e89d40251317931d2d82555ab612d6090beba0c9f972` |
| `libc.so.6` | `269ffadc51484e5e2cbcb9100a5e1cd78a72493c0e3e7b0611a5a4778718d8e9` | `c1e50a701d3245c8c45a1ba40151efe414ac41d2c9ae604087b4875e0d85c4fb` |
| `libcrypto.so.3` | `fd24b7719b3ba32a747604634f05eb672b44fbb1975ff8c5dc139c6834ffcab2` | `8173d9caa9a28f5b021082dd9e0c5859df2ce06a4d1df5b6c72fe3b3ccd7ac04` |
| `libgcc_s.so.1` | `4f502dd464a54d841973a22d6f2585ec548c1950507ab1c89e3efae4f542b2cd` | `02f3f192bf5f79b811f1e34a650fea443d407408703448906585232383957f60` |
| `libm.so.6` | `4e7324196b5d12cc5040d71b17fefb9891d103611f5e66debc7225d1884b0505` | `3a51627ed6b9bf776b69103c82ece3a32099db77821c9d92d5270a76c2aeaf58` |
| `libssl.so.3` | `6dd83ffeca4363c038c1ea94c567bd10e0089f3125fed5b99413f7689395c517` | `fa9d51fedcceb9af083c24d5acd307d0a8d375c075aece7330884785f30af81e` |
| `libstdc++.so.6` | `f7a4a80945521165ee52c335f04205dd930c46157b24e8e8689e0089326151f7` | `a68762c86d371e6041f03f03a33a78fa235809ae7d81c90185940c93c3535aed` |

Both deterministic USTAR files contain the seven unmodified DSO payloads and their loader/SONAME symlinks. Both are 12,103,680 bytes. The release bundle has SHA-256 `4bf1e5617cb1d95611a475d20f0401e95bda6efcc0a4acc2b4afdcd9a3fb814c`. The alternate bundle has SHA-256 `24752736f9b39440ba3b39a2cc8160328b6ebb1e9c6fe586bd5e1989b7ced897`.

## Signed inputs and offline verification

The [first Noble packet](../README.md) describes preparation of the baseline package cache. For the alternate, use the [2025-01-01 Ubuntu snapshot](https://snapshot.ubuntu.com/ubuntu/20250101T000000Z/) and its `dists/noble-updates/InRelease` and `dists/noble-updates/main/binary-amd64/Packages.xz`. Store these as `updates.InRelease` and `updates.Packages.xz` in the alternate cache directory. Download the five amd64 .deb files named by the signed index, preserving either their archive basenames or the short package names with a `.deb` suffix. Exact pool paths and digests are in `candidates.updates.packages` of the comparison record. The selected packages are base-files 13ubuntu10.1, libc6 2.39-0ubuntu8.3, libgcc-s1 and libstdc++6 14.2.0-4ubuntu2~24.04, and libssl3t64 3.0.13-0ubuntu3.4.

The alternate InRelease is dated 2024-12-31 23:20:40 UTC and has SHA-256 `ae728a8f985fbee6f6c7d8b9403f5f2de6e9be188b8dc4e57ccf4c767a39ff76`. Its signed Packages.xz SHA-256 is `7f0cc46885683e86cf2f5609f8212d51564eb1d8ae42d7473b393ec4d786bca6`. Both signatures verified with Ubuntu archive signer `F6ECB3762474EDA9D21B7022871920D1991BC93C`. The verifier checks the InRelease signature and hash, signed index digest/size, every selected package's SHA-256/size, and all resolved named exports and version nodes. Negative controls exercise wrong-owner and wrong-version lookups and rejection of the alternate libc package under the release's digest.

Run from the repository root using the prepared caches, GNU readelf/ar, zstd, gpgv, Python 3.12+, and a keyring containing the archive signing key. Replace the keyring path with the installed Ubuntu archive keyring when needed.

```sh
packet=research/work-items/RE-002-node115-noble-import-bindings/alternate
scratch=work/dep-pr-review
mkdir -p work/node115-runtime-reconstruction
python3 -B "$packet/compare.py" --cache "$scratch/ubuntu-cache" \
    --alternate "$scratch/noble-alternate" --keyring /tmp/node115-ubuntu-archive-keyring.gpg \
    --bundle work/node115-runtime-reconstruction/node115-noble-20250101-providers.tar \
    > "$scratch/noble-alternate/replay.json"
cmp "$packet/comparison.json" "$scratch/noble-alternate/replay.json"
sha256sum work/node115-runtime-reconstruction/node115-noble-20250101-providers.tar
```

Two independent offline extractions produced identical comparison JSON and TAR bytes. Inspection and packaging reuse the existing ELF reader and deterministic tar writer. No package installation, maintainer scripts, dynamic loader, provider code or captured node was run. Distribution files keep their upstream licenses.
