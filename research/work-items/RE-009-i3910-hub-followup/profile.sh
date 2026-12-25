#!/usr/bin/env bash
# The original wrapper (excluding its shebang) follows these branches.
if [[ "${2:-}" == --crate-name && "${3:-}" == hub_handles && "$TRIAL" == sibling* ]]; then
    exec "$@" -Cllvm-args=-likely-branch-weight=1024
fi
if [[ "${2:-}" == --crate-name && "${3:-}" == evm_hub && "$*" == *"--crate-type lib"* && "$TRIAL" == lmem* ]]; then
    args=(-Cllvm-args=-opt-disable=memcpyopt)
    case "$TRIAL" in
        lmemlxipsccp) args+=(-Cllvm-args=-opt-disable=ipsccp) ;;
        lmemlinline275) args+=(-Cllvm-args=-inline-threshold=275) ;;
    esac
    exec "$@" "${args[@]}"
fi
