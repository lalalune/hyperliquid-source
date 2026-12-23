# RE-007 #3916 · Relocation-free literal sections read only by risk code

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses, exclusive ends.

[lit.py](lit.py) uses the ten compiled consumers of
[RE-007-i3916-risk-jump-tables](../RE-007-i3916-risk-jump-tables/README.md) (same [consumers.json](consumers.json);
each consumer body has 0 bytes differing outside relocation fields there). For every `R_X86_64_PC32` field of a
consumer against a `.rodata` input section that is PROGBITS, flags exactly ALLOC (no SHF_MERGE), at least 8 bytes long
and has no relocations, the #115 address of that section is the field VA plus the displacement read at the #115
consumer minus the addend. The compiled section bytes are compared with #115 there, without masks.

## Observed ([offline.log](offline.log))

- 36 distinct sections, 36 byte-equal to #115.
- 0 covered by a data window on main (checked 2026-12-23).
- 2 not registered because a reader is not an untagged risk code window: 0x7c1986 (11 B, readers include
  vaults, a dependency window and unregistered code) and 0x7c3e82 (34 B, one unregistered reader).
- 34 registered as data windows (676 B) in `research/data-windows/fp-risk-literals.json`; bytes in
  [compiled.bin](compiled.bin), records with every reader in [records.json](records.json).

Most are serde field-name strings of risk types (for example `user_to_state`, `check_all_users_for_liquidatables`,
`perp_to_funding_interest_rate`, `token_to_pending_evm_contract`). In #115 these sections sit back to back, so a
section boundary here is the compiled input-section boundary, not a terminator in the target.

Inference, not proof: owner = risk because every registered code window referencing any byte of the section is risk
(ownership.graph data references, FDE functions only). Not covered: literals of consumers without a compiled body,
merged string sections, and literals shorter than 8 bytes.

## Reproduce

From the repository root: `python3 lit.py OBJDIR` with the objects from the jump-table packet's commands;
`python3 lit.py` without objects checks compiled.bin against #115, records.json and the shard.
