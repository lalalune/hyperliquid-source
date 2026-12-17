# RE-010 #3920 Existing RegisterAsset owner recheck

dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 8b96b890f103bbcb591bda74893eabfa5a5b00c1.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) via
`bash research/work-items/RE-010-node115-dex-disable-precedence/registration-relookup/replay.sh`
at repository root. Static only, locked offline Rust/Cargo 1.95.0,
Capstone 5.0.7, Python 3.12.3 and binutils 2.42.

Proof of change: Within ELF VA FDE 0x2c46270..0x2c472b3 the existing
[stake continuation](../registration-stake/README.md) reaches
0x2c46531. Like 0x2c46354, the call at 0x2c4654d uses slot 0x64e6a68,
RELATIVE addend 0x446af70. The normal search in that FDE selects row
zero for empty names. Otherwise it walks 0x510-byte rows, skips the Main
overflow sentinel at +0x378 and tests length then bcmp via 0x64df9f8
on schema names. First equality wins. A miss forwards 0x156 through
0x2c4684d. On 0x1a2 the caller rejects Main or unequal deployer with
0xf4. The comparison combines 16 bytes at schema +0x70 and four at
+0x80 against saved RCX, requiring mask 0xffff. There is no disabled
state read in this continuation. Earlier permissions remain required.

Equality loads row +0x50 into RBX at 0x2c46baa, forwarded at
0x2c46c30. Its interpretation as stored PDI follows the earlier
bounds check and stride multiplication of that same field at
0x2c4636f..0x2c46393. The independent registry.rs method takes the
original name and captured deployer. It returns the live row's PDI.

Test results: Base lacks resolve_registration_owner. Seven tests pass
in each profile including delegated and changed owner regression checks.
compare.rs agrees on 19,845/19,845 static cases (315 success, 9,261
misses, 10,269 owner failures). Five queries, three names per row,
21 address patterns per row. Synthetic corruption controls deliberately
duplicate names, set migrated state and offset stored PDIs. Reversing
search, dropping four address bytes or substituting position changes
123, 1,260 or 315 results. No reachability claim for corrupt states.
The empty-vector trap maps to InvalidMainDexOrder. Error payloads,
allocation and cleanup remain outside this projection. No compiled
comparison, masks, registration or gate request. Next trace the new
row call at 0x2c46d22.
