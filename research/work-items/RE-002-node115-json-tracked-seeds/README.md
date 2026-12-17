# RE-002 · JSON maps and sequences tracked by serde_path_to_error

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Three complete FDEs | Unmasked equal | Equal outside ELF relocations | Relocation-qualified | Raw exact |
| --- | ---: | ---: | ---: | ---: |
| [Earlier same-size candidates](../RE-002-i3929-harness-same-extent-wave2/) | 584 / 670 | 580 / 586 | 0 | 0 |
| [Recompiled Rust](src/main.rs) | 590 / 670 | 586 / 586 | 3 | 0 |

Every new byte is compiler output. The [source archive](bodies.bin)
concatenates five complete STT_FUNC sections. The selected three functions
keep their 21 ELF RELA fields unmodified. Four bytes within those fields
happen to agree. All 21 references remain unresolved.

## Layout test

The earlier compiler samples use discriminator 6 when returning an
error from a map and discriminators 6 and 7 in the sequence case. The
two measured map functions instead have 1 and 22 at offset 113. The
sequence uses 23 and 22 in the four differing bytes at offsets 43, 79,
93 and 98.

Compile three representative Rust enums with `#[repr(u8)]`, one owning
variant with a String and either zero, five or 21 unit variants. Read
maps and sequences through serde_json 1.0.154, serde 1.0.229 and
serde_path_to_error 0.1.20. This exercises a tracked seed on the value
path and disposal of its path state on early errors. Test nested failures,
missing separators, invalid sequences, unknown variants and valid input
in a local Rust probe with the repository’s [allocator fixture](../RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs).
Only the probe tests execute.

| Start | Bytes | Method | Selected template | Observed seed destination |
| --- | ---: | --- | --- | --- |
| `0x1dbc410` | 243 | MapAccess::next_value_seed | map1 | `0x26fc780` |
| `0x1dbdb50` | 243 | MapAccess::next_value_seed | map22 | `0x26fc5c0` |
| `0x1de45a0` | 184 | SeqAccess::next_element_seed | seq23 | `0x26fc5c0` |

Each chosen candidate has exactly one matching .text FDE of the same
length outside ELF relocations. The 22-variant pair calls the same
TrackedSeed symbol in the compiler object. Its two observed calls also
share a destination in the target. The one-variant map calls another
seed. The original Rust payload types, the code inside those helpers,
the package graph and whole ELF identity remain open.

## Controls

Recheck the earlier three negative comparisons under their HSE2 IDs.
Require each new template to retain the original relocation list.
The [report](comparison.json) keeps all eight same-length trials, including
the six-variant negative controls. Reject each one-bit corruption at
the 586 literal positions, deletion of each of the 21 fields and starts
shifted one byte in either direction. Decode the observed operands only
after the comparison, without writing them into the compiler body.

## Reproduction

Use Rust 1.95.0 and a Cargo cache containing the crates in the checked-in lockfile. The [offline log](offline.log)
contains two separate locked builds, test output and static comparisons.
The verifier reads the authenticated ELF without executing it.

```sh
set -e
p=research/work-items/RE-002-node115-json-tracked-seeds
(cd "$p" && sha256sum -c MANIFEST.sha256)
for pass in 1 2
do
  out=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$out"
  python3 -B "$p/rebuild.py" --objects "$out/target/x86_64-unknown-linux-gnu/release/deps"
done
```
