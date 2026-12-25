# Source this in bash to run build scripts written for a Linux host on macOS: GNU forms of sed, and rustc for the node's target.
export CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/true
rustc() { command rustc "$@" --target x86_64-unknown-linux-gnu; }
sed() {
    case $1 in
        -i) shift; command sed -i '' "$@" ;;
        1i*) local first=${1#1i}; shift; printf '%s\n' "$first"; command cat "$@" ;;
        *) command sed "$@" ;;
    esac
}
export -f rustc sed
