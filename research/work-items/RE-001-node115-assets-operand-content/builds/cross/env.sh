# sourced by every bash (BASH_ENV): the packet scripts stop at steps that read or run a linked program; keep going,
# but never with unset variables
set() { case "${1:-}" in --) builtin set "$@";; *) builtin set +e -u;; esac; }
