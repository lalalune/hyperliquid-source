# RE-002 #11387: why node #115 needs libstdc++ before libssl

Part of #11387 (order of the system libraries). Target: node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis; the target is not executed.

`RE-002-i11391-hl-node-link-layout` found the same seven `DT_NEEDED` libraries in hl-node and #115, but in another order:

| | Order |
| --- | --- |
| #115 | libstdc++.so.6 libssl.so.3 libcrypto.so.3 libgcc_s.so.1 libm.so.6 libc.so.6 ld-linux-x86-64.so.2 |
| hl-node before | libssl.so.3 libcrypto.so.3 libstdc++.so.6, then the same four |
| hl-node now | equal to #115 |

## Cause

Observation (`probe.sh`, `probe.log`, rustc 1.95.0): eight small programs reach one crate that links libstdc++ and one that links
libssl and libcrypto. The crate that rustc loads last comes first in the list. The first reference in the source decides which
one it loads first: `extern crate`, then `use`, then paths in code. The order of the `--extern` options, and so the order in
`Cargo.toml`, has no effect. The rule also holds when another crate lies in between.

In hl-node `use node115_rocksdb_checkpoint::...` came before the first path of `native_tls`. An `extern crate native_tls as _;`
at the top of `src/hl-node/src/lib.rs` now names the TLS crate first. No version, feature or linker option changes.

Inference for #115: the crate graph of its binary loaded openssl-sys before librocksdb-sys. Which first-party source line does
that is unknown, so the line in hl-node reproduces the order and not a known line of #115.

## Reproduce

```
p=research/work-items/RE-002-i11387-needed-order
python3 -B $p/check.py [HL_NODE_BINARY]      # #115, the probe log and a build; exit 1 if the order differs
d=$(mktemp -d) && bash $p/probe.sh "$d" | diff - $p/probe.log
python3 -m unittest tests.test_i11387_needed_order
```

Builds checked (offline, `--locked`): a dev build before the change (order differs) and after it (equal), and a release build
after it, on main `27598f7c24` with its release profile (equal; `check.log`).

## Limitations

- Two glibc version tags of #115 are still missing in that release build: GLIBC_2.5 (`splice`) and GLIBC_2.27 (`copy_file_range`).
  Both belong to `std::fs::copy` (`RE-002-i11387-pair23-B-libc-tls-xrefs`), which hl-node does not link. GLIBC_2.6, missing in
  earlier builds, is there now.
- Any new crate that reaches librocksdb-sys through an earlier `extern crate` or a macro would change the order again. `check.py`
  with a build shows it; the unit test only reads the source line.
