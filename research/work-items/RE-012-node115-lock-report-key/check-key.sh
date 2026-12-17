set -eu
d=work/lock-key
mkdir -p "$d"
rustc +1.95.0 --version
for version in base changed; do
    echo "$version"
    if [ "$version" = base ]; then
        git show f6f8fed12c0159bc641db2326aa7c7d1a3cc7b50:src/net-utils/src/rw_lock.rs > "$d/source.rs"
    else
        cp src/net-utils/src/rw_lock.rs "$d/source.rs"
    fi
    {
        sed -n '/^pub struct CodeLocation {/,/^}/p' src/node115-base/src/lock_id.rs
        sed -n '/^pub enum ReadSite {/,/^#\[derive/p' "$d/source.rs" | sed '$d'
        echo '#[test]'
        sed -n '/^fn delay_report_keys_format_only_caller_locations()/,/^}/p' src/net-utils/src/rw_lock/tests.rs
    } > "$d/key.rs"
    if rustc +1.95.0 --edition 2024 --test "$d/key.rs" -o "$d/key" 2>"$d/build.log"; then
        test "$version" = changed
        "$d/key" | tee "$d/result"
        grep -q '1 passed; 0 failed' "$d/result"
    else
        test "$version" = base
        grep -m1 'error\[E0599\]: no method named .report_key' "$d/build.log"
    fi
done
