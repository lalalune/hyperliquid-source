# RE-007 #3916 · Relocation-free literal sections read only by risk code

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses, exclusive ends.

[lit.py](lit.py) uses the ten compiled consumers of
[RE-007-i3916-risk-jump-tables](../RE-007-i3916-risk-jump-tables/README.md) (each consumer body has 0 bytes differing
outside relocation fields there) and the twelve of
[RE-007-i3916-risk-margin-table-serde-wave2](../RE-007-i3916-risk-margin-table-serde-wave2/README.md) (0 non-relocation
differences reported by that packet), listed in [consumers.json](consumers.json). For every `R_X86_64_PC32` field of a
consumer against a `.rodata` input section (its section symbol or a symbol defined in it) that is PROGBITS, flags exactly ALLOC (no SHF_MERGE), at least 8 bytes long
and has no relocations, the #115 address of that section is the field VA plus the displacement read at the #115
consumer minus the addend and the symbol's offset in the section. The compiled section bytes are compared with #115 there, without masks.

## Observed ([offline.log](offline.log))

- 49 distinct sections, 49 byte-equal to #115.
- 10 already covered by a data window on main (checked 2026-12-23): 9 by RE-007-i3916-risk-visitor-link-data, 1 by RE-001-node115-rust-literal-rodata.
- 2 not registered because a reader is not an untagged risk code window: 0x7c1986 (11 B, readers include
  vaults, a dependency window and unregistered code) and 0x7c3e82 (34 B, one unregistered reader).
- 37 registered as data windows (711 B; 34 in the first run, 3 margin-table field names added later) in `research/data-windows/fp-risk-literals.json`; bytes in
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
