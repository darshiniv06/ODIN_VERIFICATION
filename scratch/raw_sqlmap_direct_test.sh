#!/usr/bin/env bash
# Ground-truth SQLi test #2: run sqlmap's CLI directly inside the
# sqlmap-api container, completely bypassing Odin's app, its REST API
# option-passing, its rule engine -- everything. Just sqlmap, talking to
# DVWA, at maximum intensity, on its own.
#
# Run this from the same machine running `docker compose` (PowerShell or
# WSL/Git Bash on your Windows host).
#
# Usage:
#   ./raw_sqlmap_direct_test.sh YOUR_PHPSESSID_HERE
#
# If this ALSO comes back "not injectable" at level=5/risk=3 (sqlmap's
# max), that's about as strong a "genuinely not vulnerable right now" as
# you can get without manually crafting UNION payloads by hand -- almost
# certainly a DVWA security-level issue (see ground_truth_sqli_test.py),
# not a bug in Odin's SQLMap adapter.
#
# If THIS finds a real injection but Odin still reports FALSE_POSITIVE,
# that confirms the bug is specifically in Odin's sqlmap REST API
# integration (option-passing, or the /scan/data extraction from Round 9),
# not in sqlmap itself or the target.

set -euo pipefail

if [ -z "${1:-}" ]; then
  echo "Usage: $0 <PHPSESSID>"
  exit 1
fi
PHPSESSID="$1"

echo "======================================================================"
echo "Running sqlmap CLI directly inside the sqlmap-api container"
echo "(bypasses Odin's app, its REST API option-passing, and its rule"
echo " engine entirely -- pure sqlmap, max intensity, direct to DVWA)"
echo "======================================================================"

docker compose exec sqlmap-api python sqlmap.py \
  -u "http://dvwa/vulnerabilities/sqli/?id=1&Submit=Submit#" \
  --cookie="PHPSESSID=${PHPSESSID}; security=low" \
  --level=5 --risk=3 --batch --flush-session \
  --technique=BEUST \
  --answers="follow=N"

echo
echo "======================================================================"
echo "Same test against the login form (F-SQLI-003's target)"
echo "======================================================================"

docker compose exec sqlmap-api python sqlmap.py \
  -u "http://dvwa/login.php" \
  --cookie="PHPSESSID=${PHPSESSID}; security=low" \
  --data="username=admin&password=password&Login=Login" \
  -p username \
  --level=5 --risk=3 --batch --flush-session \
  --technique=BEUST \
  --answers="follow=N"
