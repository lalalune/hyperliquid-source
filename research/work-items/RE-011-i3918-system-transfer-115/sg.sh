#!/bin/sh
case " $* " in
    *" --crate-name system_transfer_115 "*" --crate-type lib "*) exec "$@" -Zshare-generics=yes ;;
    *) exec "$@" ;;
esac
