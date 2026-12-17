set -eu
p=$(dirname "$0")
mkdir -p "$1/tests"
cp "$p/cases.rs" "$1/tests"
cd "$1/tests"
for change in 's/< 32/< 32/' 's/< 32/<= 32/' 's/>= 64/> 64/' 's/pos.is_err() && //'; do
    echo "$change"
    sed "$change" "$OLDPWD/$p/tree.rs" >tree.rs
    rustc --edition 2021 --test -O cases.rs -o cases
    if ./cases --quiet --nocapture >result 2>&1; then
        grep 'cases$' result
        test "$change" = 's/< 32/< 32/'
    else
        grep 'n=.*tree=.*key=' result
        test "$change" != 's/< 32/< 32/'
    fi
done
