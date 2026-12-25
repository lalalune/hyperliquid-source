#!/usr/bin/env bash
set -euo pipefail
for path in rmp-serde-1.3.0/src/decode.rs ruint-1.20.0/src/support/serde.rs serde_core-1.0.228/src/de/mod.rs;do
    files=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/index.crates.io-*/"$path")
    test "${#files[@]}" -eq 1
    file=${files[0]}
    printf '%s  %s\n' "$(sha256sum "$file"|cut -d' ' -f1)" "$path"
    case "$path" in
        rmp-serde*) line='46|56|60|61|87|531|569|570|571|605|606|607|608|609|610|640|755|756';;
        ruint*) line='70|72|73|75|105|141';;
        serde_core*) line='1682|1686|1687';;
    esac
    awk -v pat="^($line)$" 'NR ~ pat {print NR, $0}' "$file"
done
