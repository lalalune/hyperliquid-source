# RE-002 · Tokio guards and signal registration

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static source link only. Neither the node nor the probes ran.

## Results

[Twenty-five complete FDEs](linked-code.bin) covering 3,323 bytes
compare exactly. Seven existing IDs retain their bounds and original
object SHA-256 values for 1,846 bytes. Eighteen new bodies add 1,477
bytes. Before linking, 2,849 bytes and zero complete bodies matched.
The [report](linked-comparison.json) preserves all placements,
field controls, hashes, raw aliases and offsets. The [sixteen runs](linked-text.bin)
also check 229 bytes of independently generated alignment padding.
The existing 0x5cea290 alias, donors, alternate source identities and
padding receive no additional credit.

## Version evidence

Tokio 1.53.1 builds with signal-hook-registry 1.4.8 and 1.4.2.
The earlier probe supplies code bodies. The new 1.4.2 probe reproduces
the signal table and both callback shapes, with a useful discriminator.

* The target path ends in `z_vendor/signal-hook-registry/src/lib.rs`.
  The 1.4.2 compiler emits Location records at 532:5, 588:5 and
  592:13. The probe replaces its local source path and length with the
  independently found vendor path and length for the data comparison.
  All three coordinate pairs and their relative offsets around the
  48-byte closure table match. Each report row contains hashes for
  both candidate source lines and the unchanged coordinate fields.
* The 73-byte assertion containing
  `occupied.get_mut().actions.insert` at 0x94c671 comes from this
  1.4.2 build. The 1.4.8 build emits a different assertion using
  `slot.actions.insert` at line 655. That literal is absent from the
  node. The 1.4.2 assertion ends exactly at the following 43-byte
  unwrap message. This establishes which copy of a repeated string
  is used in the metrics method. Treating the next literal from the
  other codegen unit as an immediate neighbor fails.
* Four neighboring vtables in the new compiler unit distinguish the
  I/O Error and two poison drops, including their roles despite
  equal instruction bytes. The previously exact globals initializer
  independently rechecks both complete Error assignments.

This distinguishes the two tested releases. Other releases and local
changes may share the observations. Crate identity and full node
equivalence remain open. The 3,700-byte registration function at
0x5cdbf20 and 3,410-byte tree method at 0x5cdd480 are excluded.

## Independent routing and controls

Compiled relocation extents are omitted only for fixed-span screening.
The prior context proof's GNU as and rust-lld replay relaxes both
GOTTPOFF uses from the unique initialized TLS context. The unique
adjacent five-static group from the timer source build puts the
RNG counter and signal globals at 0x64fee18 and 0x64fee20.

Each guard's cleanup target is the nearest copy on the side predicted
by its source section order. The verifier records all four other
destinations as controls. The two task-key table candidates come from
ELF RELATIVE pointers to the three compatible context callbacks.
Each of four guards tests both keys by comparing entire trial bodies.
Only the other three guards select a given recipient's key. Each
independently selects 0x64c65e0. No target instruction operand is
copied. The 68 positive source placements include repeated handle
and poison aliases. Only distinct FDEs count. Controls include 248
single-field shifts and 132 alternate placements, including TLS shifts,
the other task key, repeated literals and displaced vtable pointers.

## Offline reproduction

Use the [harness prerequisites](../RE-002-node115-tokio-harness-link/README.md#offline-reproduction)
including the timer12 objects. Both signal-hook-registry archives use
the [same MIT notice](SIGNAL-LICENSE-MIT). Tokio's MIT notice is
[retained in the runtime packet](../RE-002-node115-tokio-runtime-link/TOKIO-LICENSE).
The lock starts from the runtime probe lock with `parkprobe` replaced
by `hookprobe`. With the supplied manifest, run
`cargo +1.95.0 metadata --offline --format-version=1 --filter-platform x86_64-unknown-linux-gnu --manifest-path "$p/probe/Cargo.toml"`
to reproduce the resolution. The pinned dependency removes the errno
package from this probe. Replay uses the included lock as-is.

```sh
p=research/work-items/RE-002-node115-tokio-enter-guard-link
CARGO_BUILD_JOBS=1 sh "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate" --signal "$cache/signal-hook-registry-1.4.8.crate" --early "$cache/signal-hook-registry-1.4.2.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records independent builds and replays
in two target directories with probe paths shortened.
