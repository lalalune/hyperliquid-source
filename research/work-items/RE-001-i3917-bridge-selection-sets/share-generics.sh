#!/bin/sh
# Cargo RUSTC_WRAPPER: build only the keys crate with shared generics, and keep the
# virtual /rustc/<hash> paths of std sources in acopy, as a toolchain without rust-src does (needs RUSTC_BOOTSTRAP=1).
rustc=$1; shift
case " $* " in *" --crate-name keys "*) exec "$rustc" "$@" -Zshare-generics=yes ;; esac
case " $* " in *" --crate-name acopy "*) exec "$rustc" "$@" -Ztranslate-remapped-path-to-local-path=no ;; esac
exec "$rustc" "$@"
