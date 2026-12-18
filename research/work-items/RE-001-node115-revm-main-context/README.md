# RE-001 #3929 · Default REVM context at 0x5be7910

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c58ef323dd. Foundation allocation, dependency vendored-crates.
Question: does the public MainContext constructor account for the complete
unattributed S3 FDE 120893, including its default selector and unwind edges?
All addresses below are original ELF virtual addresses.

## Evidence

Following the caller identified in RE-021-blake2b-lookup-115, replay.py
checks the indirect call at 0x29a12c6 via 0x64e6cd0 and its RELATIVE addend.
It passes rsp+0xb10 for the result. The constructor at
[0x5be7910, 0x5be7dff) writes 13 to stack +0x70 at 0x5be792e.
At 0x5be7ce0 it copies 16 bytes from stack +0x68 to output +0x260.
The caller at 0x29a12e1 reads rsp+0xd78, exactly output +0x268.
This agrees with the default SpecId in the tested build.

The constructor references the GasParams factory via 0x64e96d8,
calls JournalInner::new at 0x5be65f0 and reaches TxEnvBuilder::build
via 0x64dfb18. The error path references the unwrap message at
0x941db8, a Debug table with TxEnvBuildError formatting at 0x5bdffd0,
and a Location at 0x64bf208. Both source and target point to
revm-context/src/tx.rs at line 93 column 33 (versioned crate directory
on the source side). Path prefixes and lengths differ. The verifier
checks suffixes, line and column, and records the target length.
The two references to 0x457d20 and 0x457d30 use a single 32-byte
object with addends -4 and 12.

The Bytes table at 0x64bf1c0 has five function relocations. The clone
at 0x5bdffa0 references the same table. The TxEnv cleanup at 0x5be7570
calls through slot +32 of its Bytes field and reaches AccessList cleanup
at 0x5be76c0 on unwind. The journal cleanup at 0x5be7360 reproduces the
JournalInner bytes in RE-001-node115-revm-journal-cleanup from the actual
Journal<EmptyDB> drop symbol. Two references through 0x64e6cd8 reach
the Arc slow path at 0x5be3ec0. Its release size 0x810 agrees with
the two counters and the 256 u64 elements of the GasParams table.
These associations follow compiler symbols and relocation edges.
The indirect Bytes call can take other tables for non-default inputs.

## Reproduce

From the repository root on Linux AMD64, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, rustc 1.95.0 (59807616e), LLVM 22.1.2. Cache the
Wave 3 revm41 dependencies plus bytes 1.11.1 from Wave 2b. Static
inspection and offline builds only. The Rust probe takes the address
of the public revm-handler 41.0.0 MainContext::mainnet implementation.
build.sh verifies the isolated lock change for bytes and uses ThinLTO,
overflow checks, eight probe units and tikv-jemallocator.

```sh
set -eu
p=research/work-items/RE-001-node115-revm-main-context
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/context-a work/context-b; do
    python3 -B "$p/replay.py" --check "$out" > "$out.log"
    diff -u "$p/offline.log" "$out.log"
done
CONTROL=1 bash "$p/build.sh" work/context-control
python3 -B "$p/control.py" work/context-control | diff -u "$p/control.log" -
```

Use separate build directories. Initial capture used --record and
--register in separate roots followed by make catalogue.

## Results and limits

Two builds reproduce objects.bin and records.json. Only the constructor
is registered. It has 1,186/1,263 raw bytes equal and 1,167/1,167 equal
outside 24 four-byte PC32, PLT32 or GOTPCREL object fields. Its 64
LSDA bytes at 0x3fd35c agree. The seven supporting functions contribute
zero new coverage (1,042 bytes, 953 raw, 914/914 outside 32 fields).
The verifier checks all target displacements and rejects changes to
each, changed first opcodes, truncation and changed exception tables.
No target addresses are written into the probe.

The successful configuration enables optional_balance_check,
optional_eip3607 and optional_no_base_fee. Removing all three produces
1,246 bytes and fails the complete-extent check. This supports a layout
without uniquely identifying flags, crate revisions or node build profile.
Static Bytes conversions, full error formatter, allocator and external
imports, full CFI, dynamic dispatch and whole-program identity remain
open. No gate change. Next compare the enclosing caller's field updates
against the public context configuration and transaction layout.
