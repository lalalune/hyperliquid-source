# RE-002 #11387 · Can #115 distinguish const-hex 1.14.0 from 1.14.1?

- Component ID: `RE-002` / `foundation`.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Checkout base: `4bcc754a839034ddd665f940ac4e2a7910a9d759`.
- Claim status: the byte, source-coordinate, and archive comparisons below are observations; the release-identifiability bound is an inference limited to those witnesses.
- Included scope: public const-hex 1.14.0 and 1.14.1 archives, four retained raw-equal target bodies, and eight target `Location` records.
- Excluded scope: private revisions, target feature/dependency closure, complete crate coverage, and whole-ELF or full-node equivalence.

## Result

The existing #115 witnesses do **not** justify selecting const-hex 1.14.0 over
1.14.1. Both releases fit every retained target source coordinate. Their
changed normal source is equivalent for the compared Linux x86-64 code paths;
the other archive changes are metadata, development-only, documentation, or a
redundant unsafe-block shape. Preserve the 1.14.0/1.14.1 compatibility range:
this packet supplies no evidence for an exact target lockfile pin.

This is a validated negative result. It does not replace the earlier raw
1.14.0 body matches and does not claim that either public archive was the
unmodified target input.

## Evidence

### Target and retained raw bodies

All addresses are ELF link-time virtual addresses. `source_offset` is a byte
offset in the prior packet's `linked-code.bin`. The replay reads the target
`.text` bytes and rechecks them byte-for-byte against that retained source
image, its comparison record, and the 1.14.0 archive identity. No field is
masked or copied from the target into the source image.

| Target extent | Bytes | `source_offset` | SHA-256 |
| --- | ---: | ---: | --- |
| `0x167a940..0x167a9b2` | 114 | 0 | `bf235893f6725242886c3ba44a1c903480f203225b2becb98f730b884a344d9d` |
| `0x167a9c0..0x167abfb` | 571 | 114 | `3154d2ed5168d9e3ffc358e817ef9342c6e2cc5e3974104eebdbe225d0207e7d` |
| `0x167ac00..0x167afcf` | 975 | 685 | `bc8bb724f996464acc29a2d6f7647d9553a120d6649af31b49438b183606f3f1` |
| `0x167afd0..0x167b261` | 657 | 1660 | `4f6edb464567bf90e3ba5e2f9ac743c416b7aa1828938a5036f4e61ce2543f1d` |

The four rechecks cover 2,317 raw-equal bytes. Their complete-FDE boundaries,
placements, and original compiler comparison are imported from
[`RE-002-node115-const-codecs-link`](../RE-002-node115-const-codecs-link/README.md);
this replay does not independently rerun that compiler or placement proof.
These are selected bodies, not a complete const-hex coverage denominator.

### Target source locations

The replay scans `.rela.dyn` `R_X86_64_RELATIVE` entries and decodes the
const-hex `Location` records in `.data.rel.ro`. Every record uses path VA
`0x4499cb`, containing
`/home/ubuntu/hl/code_Mainnet/z_vendor/const-hex/src/lib.rs`.
Both public releases contain the same source line and a valid token start at
all three unique coordinates.

| `Location` VA | Source coordinate |
| --- | --- |
| `0x63f6020` | `src/lib.rs:561:20` |
| `0x63f64e8` | `src/lib.rs:561:20` |
| `0x64075c0` | `src/lib.rs:659:26` |
| `0x64075d8` | `src/lib.rs:677:12` |
| `0x6445908` | `src/lib.rs:561:20` |
| `0x648f528` | `src/lib.rs:561:20` |
| `0x64b1020` | `src/lib.rs:561:20` |
| `0x64bef50` | `src/lib.rs:561:20` |

### Public source archives and normalization

The archives were copied from the existing local Cargo cache; this analysis
used no network retrieval. Both are licensed `MIT OR Apache-2.0`, and their
license texts are retained beside the archives.

| Release | Archive SHA-256 | Archive VCS revision |
| --- | --- | --- |
| 1.14.0 | `4b0485bab839b018a8f1723fc5391819fea5f8f0f32288ef8a735fd096b6160c` | `624ea075fa311ebdfdcf24029e5b70944ad5e29e` |
| 1.14.1 | `83e22e0ed40b96a48d3db274f72fd365bd78f67af39b6bbd47e8a15e1c6207ff` | `056454ce71e14f36b20f218e5fa2b4a8ce7be459` |

`LICENSE-MIT` SHA-256 is
`23f18e03dc49df91622fe2a76176497404e46ced8a715d9d2b67a7446571cca3`;
`LICENSE-APACHE` SHA-256 is
`62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a`.

Each archive contains 21 files. Fifteen are byte-identical; exactly these six
differ:

- `.cargo_vcs_info.json`, `Cargo.toml`, and `Cargo.toml.orig`: release
  metadata. Normal manifests and features compare equal after masking the
  package version and excluding development dependencies.
- `Cargo.lock`: each archive's development lock, not a recovered #115 lock.
  Version 1.14.1 also removes the development-only `hex-literal` dependency.
- `src/impl_core.rs`: documentation-link syntax and a redundant explicit
  unsafe block with trailing-comma formatting. Non-doc source compares equal
  after canonicalizing that block.
- `src/traits.rs`: 1.14.1 moves the `Arc` import and implementation behind
  `target_has_atomic = "ptr"`. That condition is true on Linux x86-64, so the
  selected implementation is unchanged there. This argument does not extend
  to targets without pointer-width atomics.

The comparison rejects any additional or unclassified archive difference.
The masks and canonicalizations above are source-analysis normalizations, not
masks in the four raw target/source body comparisons.

## Offline replay and controls

From the repository root, using Python 3.12.16 and only its standard library.
The recorded replay ran on Darwin 25.2.0 arm64; it statically parses the Linux
x86-64 target and does not execute it.

```sh
p=research/work-items/RE-002-i11387-const-hex-release-ambiguity
python3 -B "$p/replay.py" > "$p/offline.log"
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The default replay is read-only and performs no compiler invocation, network
access, or captured-target execution. `--write` regenerates only
`measurements.json`; it was generated with:

```sh
python3 -B "$p/replay.py" --write
```

The replay verifies the full target digest, archive and license identities,
raw body bytes, comparison-record hashes, target source locations, normalized
source claims, and the non-exact-release conclusion. It also requires all six
corruption/overclaim controls to be rejected:

1. wrong target digest;
2. one-bit target-body corruption;
3. unexpected archive source difference;
4. source-location corruption;
5. exact-release overclaim;
6. non-x86-64 target.

`measurements.json` SHA-256 is
`8f644ceb90218232ac50ce9eab9ae35e270dfefbdaeb4ca6bdc921eeef6277a0`.
The raw replay output is retained in `offline.log`.

## Results and limitations

- **Observed:** four retained bodies / 2,317 bytes remain raw-equal; eight
  target `Location` records / three unique coordinates fit both releases;
  archive differences are limited to the six classified files above.
- **Inferred:** these witnesses cannot distinguish 1.14.0 from 1.14.1 on
  Linux x86-64, so an exact target release pin is unsupported.
- **Unknown:** the actual target lockfile, unmodified-crate status, private
  patches, complete feature and dependency closure, and unretained crate code.
  No whole-node build or binary-equivalence claim is made.
- No `Cargo.lock`, dependency registry, byte-window registry, generated
  catalogue, progress gate, or component completion state is changed.

Next question: does any additional target-backed code or data witness
actually distinguish these two releases, rather than merely repeating the
shared witnesses?
