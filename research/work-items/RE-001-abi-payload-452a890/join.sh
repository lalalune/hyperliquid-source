#!/bin/bash
# Replace the transient decoder harness's signature stand-in with message.rs.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
packet=$(dirname "$0")
string=research/work-items/RE-001-abi-string-38d3490
base=research/work-items/RE-001-abi-error-3897e00
mkdir -p "$2/input/probe"
cp -R "$1/probe/src" "$2/input/probe/"
for side in a b; do
    mkdir -p "$2/input/$side"
    ln -sfn "$(realpath "$1/$side/release")" "$2/input/$side/release"
done
python3 - "$packet/message.rs" "$2/input/probe/src/core_writer.rs" <<'PY'
from pathlib import Path
import sys

message, path = map(Path, sys.argv[1:])
body = message.read_text().replace('use std::any::Any;', '').replace('pub fn message(', 'fn panic_message(')
code = path.read_text()
code = code[:code.index('/// Stand-in')] + body + '\n' + code[code.index('/// Decode untrusted'):]
path.write_text(code.replace('let input = keep(', 'keep(panic_message as fn(Box<dyn Any+Send>)->String);let input = keep('))
PY
sed "s/const_hex::encode(input)/super::hex(input)/" "$string/tuple.rs" >"$2/error.rs"
echo 'fn hex(bytes: &[u8]) -> String { const_hex::encode(bytes) }' >>"$2/error.rs"
sed 's/for variant in probe control/for variant in probe/' "$base/build.sh" >"$2/build.sh"
bash "$2/build.sh" "$2/input" "$2"
