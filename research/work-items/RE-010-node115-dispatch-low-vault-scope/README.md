# RE-010 #3924 · CreateVault group selection

Action-dispatch, Linux x86-64 node #115, ELF virtual addresses.
Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `51380396669285a5593aaed6525116922d3c9dec`. Static only.

## Observations

In the previously partial [action check](../RE-010-node115-action-check-2bdb920/README.md)
the dispatcher at 0x2bdb920 uses the table at 0x60a1f0. Entry 7 goes to
0x2bdba28, adds eight to the action address and calls 0x283b520 at
0x2bdba2f. The callee never reads the payload. It stages an empty tree
and a zero key, calls the vacant-entry insertion routine, copies three
words to output +16, then writes 1 at +8 and tag 0x1a2 at +0.
The two previously registered [zero-set handlers](../RE-010-node115-zero-set-direct/README.md)
share all four destinations. Only the missing third FDE earns new credit.

## Inference and limits

The [dispatch arm index](../RE-010-node115-dispatch-switches-aligned/arms.tsv)
suggests CreateVault. The return is consistent with
`Ok(Some(BTreeSet::from([0u64])))`. This selects a group before execution.
The group meaning, unused argument layout, error variants and original Rust
types remain inferred. This does not implement vault creation.

## Evidence

One previously unregistered complete FDE, 0x283b520..0x283b5a1.
The linked Rust symbol spans 129 bytes. Of these 115 match raw, including
two incidental matches inside relocation fields. All 113 bytes outside
the four displacements match. Zero raw-identical functions, one
relocation-qualified function and zero unmatched over this one-function
sample. See records.json for raw target bytes, differences, helper hashes,
linker destinations and masks. rebuilt.hex contains the original linked
Rust bytes without placement. Both builds use separate empty Cargo homes
and target directories.

| Offset | Linker field | Target check |
| --- | --- | --- |
| 61 | PLT32 | VacantEntry::insert_entry at 0x26d59a0, 236 B |
| 111 | PLT32 | BTreeMap drop at 0x24722c0, 730 B |
| 119 | PLT32 | PLT 0x63f0a50 via JUMP_SLOT for _Unwind_Resume |
| 125 | GOTPCREL | slot 0x64df4c0 via RELATIVE to panic_in_cleanup at 0x1680cab |

Each field has width four and addend -4. The verifier resolves each linked
call to its symbol or dynamic relocation and checks the corresponding
node opcode and destination against both registered copies. The target
helpers have separate [insert](../RE-002-node115-hashbrown-collections-edit-link/README.md),
[drop](../RE-002-node115-hashbrown-residual-containers-link/README.md) and
[cleanup](../RE-002-node115-sysroot-call-link/README.md) evidence.
Helper bodies are excluded. In particular the rebuilt drop schedules two
moves in reverse order at +67. No unwind metadata equivalence or component
gate is claimed. Next check the shared single-asset group path at 0x25e3b00.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, GNU objdump 2.42 for inspection,
rustc 1.95.0 (59807616e 2026-04-14), Cargo release, edition 2021, thin LTO,
16 CGUs, opt-level 3, checked overflow, vendored tikv-jemallocator 0.6.0.
The allocator emits two existing cfg warnings. The Python controls redirect
each call on each side and change a success-tag byte. The Rust test exercises
both extreme payloads.

```sh
p=research/work-items/RE-010-node115-dispatch-low-vault-scope
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_dispatch_low_vault_scope_115
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR="$PWD/work/scope" cargo test --offline --locked --manifest-path "$p/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
