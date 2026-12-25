# RE-002 · sha2 0.9.9 SHA-512 Engine512 finish and update (issue 11389, part p20)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis and compiler output only; no node binary was run.

## Result

Two windows newly registered (shard research/byte-windows/dep-p20-sha512-engine.json), 606 bytes,
540 raw-equal before linking. Every byte outside compiler relocation fields agrees, and the 13 relocation
symbols resolve to one address each in the target (see [offline.log](offline.log)):

| #115 extent | bytes | raw-equal | function |
| --- | ---: | ---: | --- |
| 0x5c5f540..0x5c5f66a | 298 | 268 | sha2 0.9.9 sha2::sha512::Engine512::finish (block-buffer 0.9.0 len128_padding_be inlined) |
| 0x5c5f670..0x5c5f7a4 | 308 | 272 | sha2 0.9.9 sha2::sha512::Engine512::update |

These are published-crate functions (component foundation, dependency vendored-crates, as for the
neighbouring sha2 dispatch windows). They are not first-party credit. The part-list labels of both
functions (avx2_cpuid::init_get) were neighbour labels.

## Identification (observations)

* The panic Locations used by 0x5c5f540 name z_vendor/block-buffer-0.9.0/src/lib.rs lines 132, 139 and 214;
  0x5c5f670 also names z_vendor/sha2-0.9.9/src/sha512.rs line 30. Both call the registered sha2
  x86 compress dispatcher 0x5c63e10 directly.
* RE-009-node115-ed25519-consensus-verify reports 0x5c5f540 as the unregistered block-buffer finish that
  ed25519_consensus VerificationKey::verify reaches. curve25519-dalek-ng 4.1.1 and sha2 0.9.9 are both
  linked in #115 (z_vendor paths).

## Method

[harness](harness/) is the RE-009 harness (ed25519-consensus 2.1.0, curve25519-dalek-ng 4.1.1, sha2 0.9.9,
Rust 1.95.0, ThinLTO, 4 codegen units). The only change is that cpufeatures is pinned to 0.2.12 (lockfile
diff in offline.log: version and checksum). That pin comes from RE-002-node115-sha2-dispatch-link, which
showed that the #115 sha2 dispatcher has the 0.2.12 feature check. [build.sh](build.sh) uses a scratch
CARGO_HOME that links the cached crates plus the original crates.io archive that packet keeps.
[census.py](census.py) is the census of RE-002-i3929-p20-revm-trie with only the targets, names and window
fields changed. It compares complete .eh_frame FDE extents and requires the same bodies from two fresh builds.

Negative control (offline.log): the unmodified RE-009 harness (cpufeatures 0.2.17) inlines the dispatcher
and emits 436-byte and 408-byte bodies, so neither target length occurs.

Not established: the rest of the #115 crate graph, and callers of update other than the ed25519 path.

## Replay

    p=research/work-items/RE-002-i11389-p20-sha512-engine
    python3 $p/census.py                                  (replay, no compiler)
    sh $p/build.sh "$(mktemp -d)"                         (prints DIR)
    python3 $p/census.py --rebuild DIR
    (cd $p && sha256sum -c MANIFEST.sha256)
