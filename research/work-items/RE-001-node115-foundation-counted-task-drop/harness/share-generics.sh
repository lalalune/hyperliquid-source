#!/bin/sh
# RUSTC_WRAPPER for rebuild.py: crate task_up only gets -Zshare-generics=yes (RUSTC_BOOTSTRAP for that crate only).
case " $* " in
*" --crate-name task_up "*) RUSTC_BOOTSTRAP=1 exec "$@" -Zshare-generics=yes ;;
esac
exec "$@"
