# RE-001 3925: vault deposit core 0x44ae810 (matches outside relocation fields)

Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. MIT. Static analysis and
independently built Rust only. rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 5 codegen
units for the gate crate, tikv-jemallocator 0.6.0, the lockfile of the p01 harness.

## Result

The compiled reconstruction of the deposit admission and transfer core `[0x44ae810, 0x44af2e1)` (2,769 B, 606
instructions) has the same length and the same bytes as node 115 outside the ELF relocation fields of the rebuilt
object: 2,576 of 2,769 bytes are raw-equal and the other 193 lie in the 49 masked relocation fields (196 bytes), and `packet.py --verify`
rejects all 2,573 one-bit changes of the saved body. All 606 instructions are equal in sequence. Every number is in
[offline.log](offline.log). The window `node115-i3925-vaults-44ae810` (research/byte-windows/vaults-lead.json) replaces
the extent-mismatch window of [RE-001-i3925-p01-deposit-core](../RE-001-i3925-p01-deposit-core/README.md), which
lists it in its withdrawn.json.

Masked fields are not predicted by a link: as in the p01 packet, each relocation value is decoded from node 115 and its
destination is checked against what the object names. Two of them are panic Locations whose content differs (node 115
names `l1/src/vault/mod.rs:382:34` and `:401:58`, the harness names its own file); see the p01 packet's `packet.py`.

## How it was reached

The harness is the one of [RE-001-i3925-vaults-deposit-core-narrow](../RE-001-i3925-vaults-deposit-core-narrow/README.md)
(605 of 606 instructions) plus one step ([steps.json](steps.json)): the follower-row update after `add_deposit`
(lookup, `unwrap()`, `deposited`, `net`, `time`) is an inline helper `record` in the gate crate. It moves the
unwrap panic block in the IR order, so branch folding no longer moves the U45 exit in front of the return block and the
U45 and second U2 tails stay apart, as in node 115. The narrow packet lists the earlier steps (transfer helper in the
base crate, stubs that do not capture the vault, context built before the call, `V4(User, f64)`).

The withdraw gate built from the same harness is the control: it still verifies against its window 0x44ab4a0
(2,831 B, 2,552 raw-equal, 2,551 one-bit changes rejected).

Callees are stubs that model their calling contract (they do not capture the vault pointer; `add_deposit` writes
through it); they are not reconstructions. `add_deposit` 0x44ad9e0 stays unmatched (RE-001-i3925-p01-deposit-shares-narrow3).

## Reproduce

```sh
p=research/work-items/RE-001-i3925-vaults-deposit-core-match
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash $p/rebuild.sh "$(mktemp -d)"
python3 -B $p/packet.py --verify
python3 -m unittest tests/test_vaults_deposit_core_match_115.py tests/test_p01_deposit_core_115.py
```

No gate is changed.
