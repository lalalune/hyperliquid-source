#!/bin/bash
# Source faults: each must fail a test. Restores the file after each.
set -u
f=src/hl-node/src/sub_accounts.rs
T="env CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml"
cp $f work/sub_accounts.rs.orig
python3 - <<'PY'
s=open("src/hl-node/src/sub_accounts.rs").read()
s=s.replace("crate::engine::format_hex_20(account),\n        crate::engine::format_hex_20(master),","crate::engine::format_hex_20(master),\n        crate::engine::format_hex_20(account),")
open("src/hl-node/src/sub_accounts.rs","w").write(s)
PY
git diff --stat $f
if $T --test block_actions the_sub_accounts_row_writer 2>&1 | grep -q "test result: FAILED"; then echo "control swap-addresses: rejected"; else echo "control swap-addresses: SURVIVED"; fi
cp work/sub_accounts.rs.orig $f
python3 - <<'PY'
s=open("src/hl-node/src/sub_accounts.rs").read()
a="""    if !dex.is_empty() {
        return Err("unknown dex".into());
    }
    let Some(rows) = rows else { return Ok("null".into()) };"""
b="""    let Some(rows) = rows else { return Ok("null".into()) };
    if !dex.is_empty() {
        return Err("unknown dex".into());
    }"""
assert s.count(a)==1
open("src/hl-node/src/sub_accounts.rs","w").write(s.replace(a,b))
PY
git diff --stat $f
if $T --test block_actions sub_accounts_select 2>&1 | grep -q "test result: FAILED"; then echo "control rows-before-dex: rejected"; else echo "control rows-before-dex: SURVIVED"; fi
cp work/sub_accounts.rs.orig $f
python3 - <<'PY'
s=open("src/hl-node/src/sub_accounts.rs").read()
a='let name = serde_json::to_string(name).expect("a string serializes to memory");'
assert s.count(a)==1
open("src/hl-node/src/sub_accounts.rs","w").write(s.replace(a,'let name = format!("\\"{name}\\"");'))
PY
if $T --test block_actions the_sub_accounts_row_writer 2>&1 | grep -q "test result: FAILED"; then echo "control unescaped-name: rejected"; else echo "control unescaped-name: SURVIVED"; fi
cp work/sub_accounts.rs.orig $f
git diff --stat $f
echo controls done
