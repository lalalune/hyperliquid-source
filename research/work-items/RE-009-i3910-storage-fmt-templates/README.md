# RE-009 node 115: merged format templates and db/src file names that only storage code reaches (issue 3910)

- Component: `storage`. Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: 34 NUL-terminated strings in merged `.rodata` (1,009 B) are raw-equal to strings a Rust 1.95.0 probe
  emits into `.rodata.str1.1` (SHF_MERGE|SHF_STRINGS). 29 are `format_args!` templates and 5 are the `db/src`
  file names of the 28 storage panic Locations ([locations packet](../RE-009-i3910-storage-locations/README.md)).
  They are registered as 34 data windows in `research/data-windows/storage-fmt-templates.json`:
  24 first-party `storage` (665 B) and 10 tagged `vendored-crates` (344 B: 2 `rocksdb` crate property
  messages, 8 rmp-serde error messages), following the tag of the registered windows that read them.

## Observations

- Rust 1.95.0 encodes a template as length-prefixed pieces (a byte below 0x80, or 0x80 and a u16) and one 0xc0
  byte per plain `{}` argument, then a NUL. Scratch probe builds (not committed) with `{}`, `{:?}`, explicit
  positions, specs and pieces of 127, 128, 130 and 200 bytes showed: templates without NUL bytes go to
  `.rodata.str1.1`; specs and long pieces add NUL bytes and move the template to an unmerged `.rodata..Lanon.*`
  section, which this packet does not handle (`decode` rejects them). `{}` and `{:?}` give the same template.
- Selection (`--scan`, recorded in `target.json`): every RIP-relative operand of a registered `storage` byte
  window that lands on a `.rodata` byte preceded by NUL, decodes as a template and is not yet covered by a data
  window. All referrers are found by scanning the whole `.text` for disp32 fields after a RIP-relative ModRM byte
  that resolve into the string (start or interior). A string is taken only if every referrer is an operand that
  capstone decodes inside a registered `storage` window, all those windows carry the same dependency tag, and
  nothing points inside it. 13 strings are dropped with the reason in `target.json` (for example `{}`,
  `{}/checkpoint` and `missing field` templates, which other components or unregistered code also read).
- The five file names are reached through the `.rela.dyn` RELATIVE addends of the Location records, not
  through code. Each is preceded by NUL and ends in its own NUL.

## What the comparison shows, and what it does not

- Limit: the template text was decoded from #115 and written back into the probe, so equality does not recover
  source text independently. It confirms the encoding, the extent of each string (whole merged unit, its own
  NUL included) and that rustc places it in a merged string section; the referrer scan fixes the owner.
- Limit: a template does not tell `{}` from `{:?}` or the argument types; the probe uses `u64` for all.
- Limit: identical strings are merged by the linker into one copy, so the owner is the set of code that reads
  that copy. For the 34 taken strings that is storage windows only.

## Reproduce

```sh
P=research/work-items/RE-009-i3910-storage-fmt-templates
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/templates.py --verify
python3 tools/run_tests.py --only tests/test_storage_fmt_templates_3910_115.py
```

A rebuild needs Rust 1.95.0, pyelftools, capstone and numpy: `--scan` (about 2 minutes) rewrites `target.json`,
`--build DIR` (new directory) writes and builds the probe (the committed copy is `probe-src/`), `--objects DIR`
writes `probe.bin` and `records.json`, `--register` writes the shard. `offline.log` holds the output of all five.
