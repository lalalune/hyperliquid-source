# SPDX-License-Identifier: MIT
"""RE-012 #11361: counts what Python answers in the place of node #115 while halts.py and votes.py interpret it."""


class Table(dict):
    """Hooks by address. Notes in `taken` each one that the interpreter takes."""

    def __init__(self, hooks, taken):
        super().__init__(hooks)
        self.taken = taken

    def get(self, at, default=None):
        hook = super().get(at, default)
        if hook:                                        # an import has a made-up address from 0xfeed0000 on
            self.taken[hook.__name__ if at >= 0xFEED0000 else f"{at:#x} {hook.__name__}"] += 1
        return hook


def watch(machine, taken):
    machine.calls, machine.slots = Table(machine.calls, taken), Table(machine.slots, taken)


def words(taken):
    return ", ".join(f"{name} {times}" for name, times in sorted(taken.items()))
