#!/bin/sh
# Cargo RUSTC_WRAPPER: build only the keys crate with shared generics (needs RUSTC_BOOTSTRAP=1).
rustc=$1; shift
case " $* " in *" --crate-name keys "*) exec "$rustc" "$@" -Zshare-generics=yes ;; esac
exec "$rustc" "$@"
