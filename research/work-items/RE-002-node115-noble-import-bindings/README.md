# RE-002 · Reconstructing the shared-library providers for node #115

Linux x86-64 node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) requests 498 versioned dynamic symbols from seven shared-library providers. The [official node Dockerfile](https://github.com/hyperliquid-dex/node/blob/405cc08b17a727ee51b0f9128918955a84439915/Dockerfile) selects Ubuntu 24.04 by tag. The [earlier loader study](../RE-002-node115-ubuntu-runtime-closure/README.md) authenticated one suitable Noble package set. The new comparison binds its exported symbol values and types to the referencing ELF relocation sites and regenerates the seven candidate libraries as a deterministic tar archive.

The 498 named exports comprise 448 functions, 18 indirect functions, 30 objects and two TLS symbols. 497 imports have at least one recorded dynamic relocation. The 1,451 sites comprise 924 R_X86_64_64, 272 JUMP_SLOT, 253 GLOB_DAT and two TPOFF64 entries. Ten additional weak, unversioned imports have 16 sites. The [binding records](bindings.json) retain target virtual addresses, addends and source symbol indexes. Export values use the candidate provider's own ELF coordinates. For indirect functions they identify resolvers. TLS placement, loader interposition, load biases and CPU-dependent function selection remain open.

## Reproduce from signed packages

Use GNU readelf, ar, zstd, curl, gpgv, Python 3.12+ and Ubuntu's archive keyring. The signer fingerprint is pinned to `F6ECB3762474EDA9D21B7022871920D1991BC93C` and the InRelease hash, signed package-index hash, five package hashes and seven member hashes are checked. No maintainer scripts or captured executable run.

```sh
packet=research/work-items/RE-002-node115-noble-import-bindings
mkdir -p work/node115-runtime-reconstruction
python3 -B "$packet/rebuild.py" --cache work/node115-runtime-reconstruction/packages \
    --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg --fetch --check \
    --bundle work/node115-runtime-reconstruction/node115-noble-providers.tar
sha256sum work/node115-runtime-reconstruction/node115-noble-providers.tar
```

With the same cache, omit `--fetch` to replay offline. The uncompressed 12,103,680-byte tar has SHA-256 `4bf1e5617cb1d95611a475d20f0401e95bda6efcc0a4acc2b4afdcd9a3fb814c`. It contains the seven package-provided DSOs and the interpreter and SONAME symlinks. The tar uses fixed metadata and path ordering. The package payloads are unmodified. The negative controls select a wrong owner, a wrong export version and a missing interpreter symlink. A comparison against the previously retained Jammy packages lacks six versioned imports.

A digest of the actual machine's shared libraries or a manifest pinning its image is still needed to identify historical library bytes. This result establishes a specific reproducible runtime candidate and leaves all node acceptance gates unchanged.
