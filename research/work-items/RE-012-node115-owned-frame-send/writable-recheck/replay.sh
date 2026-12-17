set -euo pipefail
p=$(dirname "$0")
for script in timer-budget/check_budget.py socket-budget/socket.py lazy-registration/registration.py; do
    sed -E "s@^here *=.*@here = Path('$p').resolve()@" "$p/../$script" | python3 -B - | grep -E '^(matches|ticks|ownership|branch inversion|mutated|reject inversion)'
done
