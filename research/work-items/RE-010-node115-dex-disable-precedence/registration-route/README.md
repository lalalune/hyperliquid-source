# RE-010 #3920 · RegisterAsset lookup and payload routing

Component dex-registry, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 023107ff8c2d3bd6e7664eb50e07f5705a2664cd.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) from
`bash research/work-items/RE-010-node115-dex-disable-precedence/registration-route/replay.sh`
at this revision's root. Binutils 2.42, Python 3.12.3, Capstone 5.0.7,
Rust/Cargo 1.95.0 locked offline. Only reconstructed Rust executed.

Proof of change: ELF VA FDE 0x2c47660..0x2c4d2e9 dispatches tags 0/1
to 0x2c4775d. Name byte length >=101 returns 0x158 before lookup.
0x2c47abd calls 0x446af70..0x446b06e via relocation 0x64e6a68.
For nonempty names both zero rows and exhausted scans return 0x156,
the only observed normal miss. Empty name selects row zero or traps
on no rows (represented safely as InvalidMainDexOrder).

Lookup 0x1a2 plus qword +8 equal to 1<<63 reaches the
[existing permission check](../existing-asset-admission/README.md).
The two inconsistent combinations give 0x156 at 0x2c47fa9 when
0x64f01d8 is zero. Miss plus any other word branches at 0x2c47f59
to 0x2c47fb3. After cleanup, table 0x60a848 dispatches to 0x2c487aa
or 0x2c49135. Both call 0x2c46270..0x2c472b3 and test for 0x1a2.
PrepareNew means reaching that helper, without claiming successful creation.

Test results: Base lacks route_asset_registration (compile control).
Patched src/dex-registry/src/registry.rs and tests/integration.rs pass
7/7 tests in each profile including sentinel neighbors, Main, caller
precedence, 100/101 UTF-8 bytes and missing rows. Detected 4/4 changed
table offsets and 6/6 altered branches/calls. Static ranges only.
No masks, compiled comparison, registration or gate request. Global
diagnostic branch, payload type, cleanup and mutations remain open.
Next recover the helper's first rejection and input flags.
