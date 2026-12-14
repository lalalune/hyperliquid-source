#!/usr/bin/env bash
# Exercise only the locally compiled Rust implementation with an isolated HOME.
set -eu
out=$1
deps=$2
globals="$out/globals/release/deps"
cat > "$out/setting.rs" <<'RS'
fn main() {
    use std::fs;
    let root = std::env::var("HOME").unwrap();
    let folder = format!("{root}/cham/hyperliquid_data");
    fs::create_dir_all(&folder).unwrap();
    let setting = format!("{folder}/n_restarts_to_page.json");
    assert_eq!(paths::expand("~//dir"), format!("{root}//dir"));
    assert_eq!(paths::restart_threshold(), 1);
    for (text, expected) in [
        ("0", 1), ("42\n", 42), ("2.0", 1), ("3 4", 1),
        ("18446744073709551615", u64::MAX), ("18446744073709551616", 1)
    ] {
        fs::write(&setting,text).unwrap();
        assert_eq!(paths::restart_threshold(),expected);
    }
    fs::remove_file(&setting).unwrap();
    assert_eq!(paths::restart_threshold(),1);
    println!("Resolved the synthetic home and checked eight successive threshold reads.");
}
RS
rustc +1.95.0 --crate-name setting --edition=2024 --out-dir "$out" \
    -L "dependency=$deps" -L "dependency=$globals" --extern "paths=$out/libpaths.rlib" "$out/setting.rs"
python3 -B - "$out/setting" <<'PY'
import os, subprocess, sys, tempfile
with tempfile.TemporaryDirectory() as root:
    subprocess.run([sys.argv[1]], env=dict(os.environ, HOME=root), check=True)
PY
