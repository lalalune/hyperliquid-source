#!/bin/sh
case " $* " in
  *" --crate-name up "*|*" --crate-name re11_host_sstore_115 "*) exec "$@" -Zshare-generics=yes ;;
  *) exec "$@" ;;
esac
