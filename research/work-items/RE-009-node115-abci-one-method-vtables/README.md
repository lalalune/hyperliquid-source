# RE-009 #3923: 4 one-method trait-object vtables named only by abci code, as data windows

- Component: `abci`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: 4 32-byte `.data.rel.ro` objects `[0, size, align, method]` (0x643b4c0, 0x643b540, 0x643ba40, 0x64bcc20; 128 B)
  are raw-equal to the vtables rustc 1.95.0 emits for stand-in types of the same layout (3 layouts), with every #115
  relocation word checked. Registered in [fp-abci-one-method-vtables.json](../../data-windows/fp-abci-one-method-vtables.json).
  No code window and no gate changes.
- Companion of [RE-009-node115-abci-visit-descriptors](../RE-009-node115-abci-visit-descriptors/README.md) (same helpers,
  same rules, one method slot at +0x18 instead of two). After both packets, 35 `.data.rel.ro` RELATIVE slots that name
  the start of an abci code window lie outside every data window; this packet covers 4 of them.

## Method and result (onemethod.py, output in [offline.log](offline.log))

- `--scan` takes every 32-byte object whose only `.rela.dyn` words are RELATIVE at +0x18 (the start of a registered
  `abci` code window) and optionally RELATIVE into `.text` at +0 (drop glue, else 8 zero bytes); size and align as in the
  companion. 1,598 qualify: 1,566 overlap a registered data window (mostly the first 32 bytes of the 40-byte Visit
  descriptors), 28 are dropped and 4 kept.
- Kept: at least one code referrer (REX.W RIP-relative `lea`/`mov`), every referrer in an untagged `abci` code window, no
  overlap, no reference into +8 to +0x18, and the word after the object is not a relocation that nobody names (a
  relocated, unnamed word at +0x20 means the object is longer).
- Dropped, because their referrers belong to other components (list in offline.log): 6 thread-closure vtables
  (method windows labelled maintenance-thread or state-decode-thread, referrers tagged `rust-std`), and 22 `Debug`/`Display` vtables whose method windows carry `abci` labels
  (`hardfork_fmt_*`, `l1_hash_fmt_*`, `abci_digest_fmt_*`, `ABCI state diagnostic quoted*`) while their only referrers are
  `consensus`, `node-runtime` or `foundation` windows. Those method windows are owner-review leads, not abci evidence.

## What this shows and what it does not

- Observation: drop presence, size, align and relocation layout of each kept object equal a rustc 1.95.0 one-method
  vtable for a type of that layout. The trait (likely `core::fmt::Debug` or `Display`, from the method window labels) and
  the item type are not identified; the method slot is a #115 addend checked for kind and offset only.

## Reproduce

```sh
P=research/work-items/RE-009-node115-abci-one-method-vtables
python3 $P/onemethod.py --scan
python3 $P/onemethod.py --build $TMPDIR/om
python3 $P/onemethod.py --objects $TMPDIR/om
python3 $P/onemethod.py --verify
python3 $P/onemethod.py --register
python3 tools/run_tests.py --only tests/test_abci_one_method_vtables_115.py
```
