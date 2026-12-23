set -eo pipefail
d=research/work-items/RE-008-node115-fee-trial-source/fractional-fallback
w=work/i3913/fractional-fallback
python3 "$d/replay.py" "$w/vectors" | diff - "$d/static.txt"
sha256sum "$w/vectors"
deps=$w/release/deps
rustc --edition=2021 -O "$d/sweep.rs" -L dependency="$deps" --extern node115_fee_trial="$(find "$deps" -name 'libnode115_fee_trial-*.rlib' -print -quit)" -o "$w/sweep"
"$w/sweep" < "$w/vectors"
if sed '1s/0000000000000000$/0000000000000001/' "$w/vectors" | "$w/sweep" 2>"$w/rejection"; then
    exit 1
fi
grep 'assertion.*failed' "$w/rejection"
