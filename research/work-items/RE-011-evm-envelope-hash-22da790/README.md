# RE-011 #3918 | Which hash does the projection at 0x232dff0 read?

EVM and vendored-crates. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 80ec0ff75d with companion RE-011-evm-node-drops-23046c0.
Partial static evidence. No gate requested.

## Observations

ELF virtual addresses with exclusive ends. At 0x232e3e3 the system
transaction projection calls 0x22da790 and copies 32 bytes from its
returned pointer. Direct calls also occur at 0x294d0ff, 0x29a7ac0 and
0x2a27a69. census.json retains their instruction bytes and FDE bounds.
The scan decodes E8/E9 sites from enclosing FDE starts and can miss
indirect references.

The five signed offsets at 0x5e9620 select the following arms. Each
loads a state word 32 bytes after the returned address. A zero state
returns the pointer without calling the initializer. The other path
passes the cell and the signed transaction at +16. Variant names are
inferred from the Rust enum and the linked initializer methods.

| Tag | Variant | Arm | Cell | Initializer | Vtable | Hash destination |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | Legacy | 0x22da7a4 | +0xe8 | 0x22f380f | 0x642d528 | 0x14326a0 via 0x64df970 |
| 1 | 2930 | 0x22da836 | +0xf8 | 0x22f3858 | 0x642d5c8 | 0x29886c0 |
| 2 | 1559 | 0x22da7e4 | +0x108 | 0x22f377d | 0x642d618 | 0x2988bb0 |
| 3 | 4844 | 0x22da80d | +0x128 | 0x22f397c | 0x642d5f0 | 0x2987e90 |
| 4 | 7702 | 0x22da7bb | +0x118 | 0x22f3933 | 0x642d4c0 | 0x29890a0 |

## Implementation and comparison

roots.rs retains the EthereumTxEnvelope with plain TxEip4844 (336
bytes) from alloy-consensus 2.1.1, MIT OR Apache-2.0, and both hash
accessors. Only one hash body is emitted for the comparison. The source
method name in the original remains ambiguous. Without additional
references to RlpEcdsaEncodableTx::tx_hash the typed callbacks were
18 and 1209 bytes in an exploratory build. Retaining those four
specializations reproduces the 77-byte pairs.

The sole new window is 0x22da790..0x22da87b. Two clean builds agree.
216/235 bytes are raw equal, 211/211 outside one PC32 table reference
and five PLT32 calls (four bytes each, addend -4). The five separate
object table relocations resolve to the exact target labels. CIE and
FDE programs agree after checking the CIE reference and start PC
separately. No LSDA. The replay allows bijective symbol hash and
anonymous constant renaming and the object CIE offset to vary.

The packet follows each call through a 73-byte OnceLock initializer
and both vtable pointers at +24 and +32. The 15 already registered
helpers match outside their three compiler fields each. They receive
no new coverage. The descriptor bytes and absolute relocations bind
the two once.rs Locations at 0x642d4e8 and 0x642d640 to the rustc path
at 0x44e31f. The shared runtime slots 0x64df9f0 and 0x64df830 resolve
to 0x5c87d50 and 0x1680c10. Helper unwind is outside this comparison.

## Reproduce

Linux x86-64, Rust 1.95.0, Python 3.12.3, pyelftools 0.33, Capstone
5.0.7 and binutils 2.42. Run at repository root. The build reuses the
locked RE-002-node115-deps-wave-alloy-serde manifest in two temporary
work directories, resolves its relative paths, and builds only the probe
with cargo +1.95.0 rustc --release --offline --locked --bin alloy_codecs
-j5 -- -Csave-temps -Ccodegen-units=1, opt-level 3, overflow checks and
ThinLTO. No captured code runs.

```sh
D=research/work-items/RE-011-evm-envelope-hash-22da790
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/census.py" >work/envelope-hash.log
cmp "$D/offline.log" work/envelope-hash.log
python3 -B "$D/links.py"
objdump -d -Mintel --start-address=0x22da790 --stop-address=0x22da87b artifacts/node/115/hl-node
```

offline.log records rejection of shifted table, opcode, extent and
relocation mutations. Use --register only before initial registration,
then make catalogue. The four typed hash callees are each 884 bytes
in this build versus 1253, 1253, 1386 and 1389 in tag order. None is
credited here. Legacy body, runtime implementations, global placement
and EVM denominator remain open. Next resolve the inlining differences
at 0x2987e90 and 0x29890a0.
