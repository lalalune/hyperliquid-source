#!/bin/sh
case " $* " in
  *" --crate-name up "*|*" --crate-name re11_evm_host_sload_2993bd0 "*) exec "$@" -Zshare-generics=yes ;;
  *) exec "$@" ;;
esac
