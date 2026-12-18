set -euo pipefail
src=$(dirname "$0")
lib=$1/release/deps
out=$2
mkdir "$out"
args=()
for name in anyhow restore_words tikv_jemallocator; do
    paths=("$lib/lib$name"-*.rlib)
    test "${#paths[@]}" = 1 && test -f "${paths[0]}" || exit 2
    args+=(--extern "$name=${paths[0]}")
done
opts=()
units=6
caller=$src/probe.rs
case ${3:-selected} in
    selected) ;;
    cache) opts+=(--cfg cache); units=12 ;;
    order|low|high)
        # Construct the accumulator before acquiring Args, in scratch only.
        opts+=(--cfg cache --remap-path-prefix="$out=order")
        if [[ "$3" == low ]]; then opts+=(-C llvm-args=-import-instr-limit=177); fi
        if [[ "$3" == high ]]; then opts+=(-C llvm-args=-import-instr-limit=178); fi
        units=12
        sed '/^#\[path = /d' "$caller" >"$out/probe.rs"
        caller=$out/probe.rs
        sed -e 's/argument_summary(std::env::args())/argument_summary()/' \
            -e 's/args: impl Iterator<Item = String>//' \
            -e 's/in args {/in std::env::args() {/' \
            src/node115-base/src/build_mode.rs >"$out/build_mode.rs"
        ;;
    control) opts+=(--cfg temporary) ;;
    *) exit 2 ;;
esac
# Expose the already tested output function to this caller, leaving its body intact.
sed -e '/^fn main()/,$d' -e 's/^fn read_output/pub fn read_output/' \
    "$src/../RE-012-node115-startup-output-1536720/probe.rs" >"$out/wrapper.rs"
common=(--edition=2024 -C symbol-mangling-version=v0 -C opt-level=3 -C overflow-checks=yes
        -C llvm-args=-threads=4 --out-dir "$out" -L dependency="$lib" "${args[@]}")
rustc +1.95.0 --crate-name wrapper --crate-type rlib -C linker-plugin-lto \
    -C codegen-units=16 "${common[@]}" "$out/wrapper.rs"
rustc +1.95.0 --crate-name probe -C codegen-units="$units" -C lto=thin -C linker=true \
    -C save-temps "${common[@]}" --extern "wrapper=$out/libwrapper.rlib" "${opts[@]}" "$caller"
