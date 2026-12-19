#!/usr/bin/env bash
set -eu
here=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-011-evm-compact-5b63c30
fields=research/work-items/RE-011-evm-json-fields-5b640d0
sed 's/prims hlevm rethp/prims hlevm rethp ruint/' "$base/test.sh" > "$1/test.sh"
sed 's/to: None,/to: TxKind::Create,/' "$base/checks.rs" > "$1/checks.rs"
cat "$fields/checks.rs" "$here/checks.rs" >> "$1/checks.rs"
bash "$1/test.sh" "$1"
