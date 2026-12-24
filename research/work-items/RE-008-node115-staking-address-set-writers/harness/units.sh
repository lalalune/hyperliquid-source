#!/bin/bash
# RUSTC_WRAPPER: compile the harness crates with SWEEP_UNITS codegen units, keep the objects, skip the link.
# Vendored and registry crates, build scripts and proc macros keep the flags cargo gives them.
rustc=$1
shift
source=
for a in "$@"; do
    case $a in
        *.rs) source=$a ;;
        proc-macro) exec "$rustc" "$@" ;;
    esac
done
case $source in
    '' | */vendor/* | */registry/src/* | *build.rs) exec "$rustc" "$@" ;;
esac
exec "$rustc" "$@" -Ccodegen-units="${SWEEP_UNITS:?}" -Csave-temps -Clinker=true
