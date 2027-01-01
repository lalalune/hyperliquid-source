set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <arg1>" >&2
    exit 2
fi
root=$1
p=research/work-items/RE-001-foundation-discard-2b2b3f0
mkdir -p "$root/read"
# Keep the same worker, locks and harness. Use four codegen units
# and rustc's default inliner to get the separate Harness reader.
sed -e "s@^src=.*@src=$p/worker.rs@" -e 's@dir=$root/discard$@dir=$root/read@' \
    -e 's/inline=(-Cllvm-args=-inline-threshold=240)/inline=()/' -e 's/codegen-units=1/codegen-units=4/' "$p/build.sh" >"$root/read/rebuild.sh"
bash "$root/read/rebuild.sh" "$root"
