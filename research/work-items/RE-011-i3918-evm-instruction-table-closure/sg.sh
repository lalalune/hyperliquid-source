#!/bin/sh
case " $* " in
  *" --crate-name up_bh "*|*" --crate-name up_sd "*|*" --crate-name re11_evm_blockhash_2995350 "*|*" --crate-name re11_evm_selfdestruct_2991290 "*) exec "$@" -Zshare-generics=yes ;;
  *) exec "$@" ;;
esac
