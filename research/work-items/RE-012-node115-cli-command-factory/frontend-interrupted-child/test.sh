set -eu
rustc -V
cargo -V
sha256sum src/node-runtime/Cargo.lock src/hl-node/{src/cli.rs,tests/interrupted_child.rs}
d=work/hic3927
mkdir -p "$d"
cargo build --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir work/runtime --message-format=json >"$d/deps.json"
python3 - "$d" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
names = set("chrono global_constants net_utils node_runtime node115_base node115_cli_validators node115_startup_output".split())
with (d/"extern").open("w") as out:
    for line in (d/"deps.json").read_text().splitlines():
        item = json.loads(line)
        if item["reason"] != "compiler-artifact":
            continue
        name = item["target"]["name"]
        if name in names:
            [path] = [f for f in item["filenames"] if f.endswith(".rlib")]
            names.remove(name)
            print("--extern", name+"="+path, sep="\n", file=out)
assert not names, names
PY
printf '#[path="../../src/hl-node/src/cli.rs"] pub mod cli;\n' >"$d/lib.rs"
for t in interrupted_child pending_child pending_run_values child_switches local_run_option_values pending_short; do
    printf '#[path="../../src/hl-node/tests/%s.rs"] mod %s;\n' "$t" "$t"
done >"$d/tests.rs"
common=(--edition=2024 -L dependency=work/runtime/debug/deps "@$d/extern")
rustc "${common[@]}" --crate-name hl_node --crate-type rlib "$d/lib.rs" -o "$d/libhl_node.rlib"
rustc "${common[@]}" --test "$d/tests.rs" --extern hl_node="$d/libhl_node.rlib" -o "$d/tests"
"$d/tests" --test-threads=1 --nocapture
