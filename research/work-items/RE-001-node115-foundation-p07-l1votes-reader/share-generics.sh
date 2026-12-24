#!/bin/sh
# Cargo RUSTC_WRAPPER: build only the vstate crate (defines and sorts VoteOut) with shared generics (needs RUSTC_BOOTSTRAP=1).
rustc=$1; shift
case " $* " in *" --crate-name vstate "*) exec "$rustc" "$@" -Zshare-generics=yes ;; esac
exec "$rustc" "$@"
