#!/bin/bash
case " $* " in
  *" --crate-name reload "*) exec "$@" -Zdefault-visibility=hidden ;;
  *) exec "$@" ;;
esac
