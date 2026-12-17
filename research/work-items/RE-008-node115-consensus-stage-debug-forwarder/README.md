# RE-008 · Consensus stage enum Debug forwarder at 0x2d48550 (#3926)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses.

0x2d48550 is an unregistered 47-byte FDE. Its name tables hold six consensus names in tag order:
`CertifiedTwoChain`, `CommitTx`, `CommitBlock`, `VoteTx`, `VoteBlock`, `Propose`. The same six names
appear as serde renames of `SerEnumFam50` in the
[first-party serialize census](../RE-001-node115-first-party-serialize-census/harness/src/main.rs).
The real Rust type name is unknown. `ConsensusStage` in the harness is a placeholder.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) holds the node digest, the toolchain versions, the full
[verify.py](verify.py) output, the target disassembly, the length table and the four call sites.

Proof of change: the [cargo harness](harness/) (release, `lto = "thin"`, opt-level 3, overflow checks,
default CGUs), [records.json](records.json) and [bodies.bin](bodies.bin) (the linked 47-byte harness function).
The method is the one from [the ChainName packet](../RE-008-node115-chainname-debug-forwarders/README.md).

Runtime logs: none. Only cargo and rustc ran. The captured ELF is read, never executed. No networking.

## Observations (from offline.log)

| Target FDE | Bytes | Raw equal | Non-relocation equal | Length table | Pointer table |
| --- | ---: | ---: | ---: | --- | --- |
| 0x2d48550 | 47 | 39 | 39/39 | 0x6180a8 = 17, 8, 11, 6, 9, 7 | 0x6453500 -> the six names |

- The only differences are the two `lea rcx,[rip+d]` table displacements at +12 and +23. Writing
  S + A - P for the observed table addresses into the harness body reproduces every target byte.
  Flipping any other byte fails the comparison. Two cargo builds give identical binaries.
- 0x25f8d80 calls the function directly four times (0x25f8e27, 0x25f8e94, 0x25f8f54, 0x25f8f9f). The
  surrounding code calls the formatter write_str slot (+0x18) with short literals and on two paths loads
  0x64078f8 (not checked by verify.py; read as a pad-adapter vtable for alternate mode). This looks like a
  list or set Debug entry loop.
- **Negative control.** The single-user harness bin `one` emits a relative name table (`movsxd`) and
  matches only 22/39 non-relocation bytes.

## Inferences

- 0x2d48550 is `<&T as Debug>::fmt` for a fieldless six-variant enum with derived Debug, and 0x25f8d80 is
  the Debug of a collection of that enum. The caller itself is not compared here.
- The absolute-table form implies a second user of the name table in the original module, as in the
  ChainName packet. That user is not identified.

## Unknowns

The enum real name and module, the collection type formatted by 0x25f8d80, and the second table user.

## Credit

One newly registered, relocation-qualified **consensus** window: 0x2d48550 (47 B). No gate change.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-stage-debug-forwarder
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```
