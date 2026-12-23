# RE-002 #3929 · Which GlobalContext does the Alloy caller use?

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. This packet adds a static
caller and shim verifier, its output and manifest. No registry or gate edits.

## Evidence for the coordinator

The registered 18-byte FDE at 0x5c4e380 has a generic signal-shim comparison
with unresolved type. The 0.30.0 GlobalContext deref object supplies a more
specific candidate. Its 40-byte vtable has two absolute relocations at +24
and +32 to a FnOnce shim and Once closure. The shim matches 14/18 bytes raw,
14/14 outside PLT32 at +12. Its signed field equals S + A - P for the closure
at 0x5c4e240, independently placed by the [context pair](../RE-001-node115-secp-global-contexts/README.md).
The unique RELATIVE reference to that closure gives table 0x64c1de8.
The other entry resolves to this shim. The same relative layout in another
pair could yield identical code. At this fixed VA the 0.31.1 closure fails.
This supports revising attribution with zero additional code bytes.

The [Alloy replay](../RE-011-i3922-alloy-recover-signer/README.md) compared
symbol consistency. Here the registered caller 0x14353b0..0x14357f1 has
1,029/1,089 raw bytes equal to its retained compiler body. All 60 differences
fall in 15 four-byte fields. The verifier reads the actual FDE PC and size
through the indexed .eh_frame records and decodes the RIP references and
conditional edges. No machine code is rewritten.

* Eight GOT slots have unique RELATIVE references. Seven lead to registered
  bodies checked by symbol suffix, FDE and digest (three native functions,
  two Keccak helpers, Once and unwrap_failed). The remaining slot leads
  through 0x64ffaa0 to the static context independently located by the
  [callback pair](../RE-002-node115-secp-rust-callbacks/README.md).
* Five direct fields point to the vtable, two source Locations and twice to
  the .bss word 0x64fff50 also used five times in the closure. The object
  supplies context.rs coordinates 48:18 and 61:39. Matching the versioned
  suffix, target path length and coordinates through file RELATIVE entries
  selects 0x64c1e60 and 0x64c1e78 without the caller displacements.
* Two fields (8 bytes) remain paired only. The load at 0x14354a0 and slow
  path address at 0x14357b2 agree on 0x64fe3f4 with compiled initial value 3.
  Another word initialized to 3 could pass a coordinated substitution.
  Nonzero state branches to 0x14357a3. Both fast load and post-Once reload
  converge on 0x14354be for a non-null context and 0x14357e4 for unwrap
  failure. This explains the inlined deref, including its second load.

## Provenance and limits

[Inventory](../RE-002-node115-vendor-inventory/source-coordinate-results.json)
records only src/context.rs and four in-line coordinates for this version.
[Build provenance](../RE-002-build-provenance/README.md) leaves forks and
flags open. The replay uses the context pair's published Cargo.lock inputs
secp256k1 0.30.0 (CC0-1.0, archive SHA-256
b50c5943d326858130af85e049f2661ba3c78b26589b8ab98e65e80ae44a1252)
and sys 0.10.1. Cargo builds only the selected library and dependencies
with global-context, release overflow checks and LTO disabled to inspect
ELF objects. The log includes the standalone deref and shim hex, ELF
relocations (2 PC32, 9 GOTPCREL, 4 PLT32, 1 absolute 64), with anonymous
hashes and LLVM suffixes omitted from deref names. The standalone deref
is not a separate target window. This build's closure is 297 bytes versus
312 in the node. The previous ThinLTO closure remains the peer evidence.
The native v0_10_0 names and [C comparison](../RE-002-node115-secp-c-link/README.md)
do not distinguish the exact sys patch. No exact private source, unique
release graph, full CFI comparison, runtime behavior or new coverage claim.

## Replay from repository root

Python 3, capstone 5.0.7, pyelftools 0.32, GNU ar and rustc 1.95.0.
The initial locked fetch populated the cache. Subsequent builds use two
jobs offline in fresh work directories. No node or probe execution.

```sh
make doctor
make verify
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-secp-global-contexts/Cargo.toml
p=research/work-items/RE-002-node115-dep-vendored-crates-secp256k1-0-30-0-proof
python3 -B "$p/verify.py" >work/replay.log
diff -u "$p/offline.log" work/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Controls reject each of 15 caller displacement bit flips, a changed branch
opcode and the other closure at the fixed shim. Next seek independent linker
placement for the Once state.
