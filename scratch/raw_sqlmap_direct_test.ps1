# Ground-truth SQLi test #2 (PowerShell version): run sqlmap's CLI
# directly inside the sqlmap-api container, completely bypassing Odin's
# app, its REST API option-passing, and its rule engine -- just sqlmap,
# talking to DVWA, at maximum intensity, on its own.
#
# Run this from the same PowerShell prompt where `docker compose` already
# works for you (the WSL bash version hit "docker: command not found"
# because that particular WSL distro doesn't have Docker Desktop's WSL
# integration enabled for it -- this version sidesteps that entirely by
# using the PowerShell docker CLI you already have working).
#
# Usage:
#   .\raw_sqlmap_direct_test.ps1 -PHPSESSID YOUR_PHPSESSID_HERE

param(
    [Parameter(Mandatory=$true)]
    [string]$PHPSESSID
)

Write-Host "======================================================================"
Write-Host "Running sqlmap CLI directly inside the sqlmap-api container"
Write-Host "(bypasses Odin's app, its REST API option-passing, and its rule"
Write-Host " engine entirely -- pure sqlmap, max intensity, direct to DVWA)"
Write-Host "======================================================================"

docker compose exec sqlmap-api python sqlmap.py `
    -u "http://dvwa/vulnerabilities/sqli/?id=1&Submit=Submit#" `
    --cookie="PHPSESSID=$PHPSESSID; security=low" `
    --level=5 --risk=3 --batch --flush-session `
    --technique=BEUST

Write-Host ""
Write-Host "======================================================================"
Write-Host "Same test against sqli_blind (F-SQLI-002's target -- Odin's full"
Write-Host "LITE+FULL run said 'not injectable' here, but a plain manual"
Write-Host "boolean-differential probe (ground_truth_sqli_test.py) said the"
Write-Host "opposite. This isolates whether that's a sqlmap-engine limitation"
Write-Host "at this level/risk, or something specific to Odin's REST API call."
Write-Host "======================================================================"

docker compose exec sqlmap-api python sqlmap.py `
    -u "http://dvwa/vulnerabilities/sqli_blind/?id=1&Submit=Submit#" `
    --cookie="PHPSESSID=$PHPSESSID; security=low" `
    --level=5 --risk=3 --batch --flush-session `
    --technique=BEUST

Write-Host ""
Write-Host "======================================================================"
Write-Host "Same test against the login form (F-SQLI-003's target)"
Write-Host "======================================================================"

docker compose exec sqlmap-api python sqlmap.py `
    -u "http://dvwa/login.php" `
    --cookie="PHPSESSID=$PHPSESSID; security=low" `
    --data="username=admin&password=password&Login=Login" `
    -p username `
    --level=5 --risk=3 --batch --flush-session `
    --technique=BEUST
