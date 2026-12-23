#!/bin/sh
# RUSTC_WRAPPER: lk exports its generic instances (#115 reaches these bodies through GOT slots), in one unit.
r=$1; shift
case " $* " in *" --crate-name lk "*) exec "$r" "$@" -Zshare-generics=yes -Ccodegen-units=${LK_CODEGEN_UNITS:-1};; esac
exec "$r" "$@"
