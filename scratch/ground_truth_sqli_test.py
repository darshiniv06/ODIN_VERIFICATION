#!/usr/bin/env python3
"""
Ground-truth SQLi test -- completely independent of Odin's app/pipeline.

Run this directly against DVWA to answer two questions without any of
Odin's code in the loop at all:

  1. What security level is DVWA ACTUALLY running at for this PHPSESSID
     right now (server-side truth, not the cookie the sample JSON sends)?
  2. Is the sqli page ACTUALLY exploitable with a raw boolean-based probe?

Usage (from the machine that can reach DVWA at localhost:4280 -- i.e. your
Windows host, same place you've been running docker compose):

    python ground_truth_sqli_test.py YOUR_PHPSESSID_HERE

    # Optional: also force security level to "low" for this session first
    # (the ONLY way that actually works -- submitting the real form),
    # then re-run the probes:
    python ground_truth_sqli_test.py YOUR_PHPSESSID_HERE --fix-security

Requires: pip install requests
"""
import sys
import re
import argparse
import requests

BASE = "http://localhost:4280"


def get_security_level(session):
    """Reads DVWA's actual server-side security level for this session
    by loading the Security page and scraping the highlighted current
    level out of the returned HTML -- this is server-side ground truth,
    NOT the client-supplied 'security' cookie the sample JSON sends
    (DVWA does not read a cookie by that name at all)."""
    resp = session.get(f"{BASE}/security.php", timeout=10)
    if resp.status_code != 200 or "login" in resp.url.lower():
        return None, resp
    m = re.search(r"Security Level is currently:\s*<strong>(\w+)</strong>", resp.text, re.IGNORECASE)
    if not m:
        # Fallback: some DVWA builds render this slightly differently
        m = re.search(r"currently.{0,40}?(low|medium|high|impossible)", resp.text, re.IGNORECASE)
    return (m.group(1).lower() if m else None), resp


def set_security_low(session):
    """The ONLY thing that actually changes DVWA's difficulty: a real
    POST to security.php submitting the form, same as clicking 'Submit'
    in a browser on that page. A 'security=low' cookie does NOT do
    this -- that's the misconception this whole test exists to prove
    or disprove."""
    resp = session.post(
        f"{BASE}/security.php",
        data={"security": "low", "seclev_submit": "Submit"},
        timeout=10,
    )
    return resp


def boolean_probe(session, path, param="id"):
    """Classic boolean-based differential test: id=1' AND '1'='1 should
    render the SAME as id=1 (normal, since the tautology is true), while
    id=1' AND '1'='2 should render DIFFERENT (query returns nothing,
    since the condition is false) -- IF AND ONLY IF the query is
    actually vulnerable (unescaped string concatenation). If the target
    uses parameterized queries (DVWA 'impossible' level), all three
    requests return an identical, unaffected page."""
    base_resp = session.get(f"{BASE}{path}", params={param: "1", "Submit": "Submit"}, timeout=10)
    true_resp = session.get(f"{BASE}{path}", params={param: "1' AND '1'='1", "Submit": "Submit"}, timeout=10)
    false_resp = session.get(f"{BASE}{path}", params={param: "1' AND '1'='2", "Submit": "Submit"}, timeout=10)

    base_len, true_len, false_len = len(base_resp.text), len(true_resp.text), len(false_resp.text)
    looks_injectable = (true_len == base_len) and (false_len != base_len)

    return {
        "path": path,
        "base_len": base_len,
        "true_len": true_len,
        "false_len": false_len,
        "looks_injectable": looks_injectable,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phpsessid", help="PHPSESSID cookie value from your DVWA browser session")
    ap.add_argument("--fix-security", action="store_true",
                     help="Actually submit the Security page form to set this session to 'low' before probing")
    args = ap.parse_args()

    session = requests.Session()
    # NOTE: deliberately NOT using session.cookies.set(..., domain=...) --
    # requests' cookiejar domain-matching can silently refuse to attach a
    # cookie whose stored domain doesn't exactly match how the target host
    # is spelled in each request, which is indistinguishable from "the
    # session really is invalid" (both just look like an unauthenticated
    # response). Setting it as a default header instead guarantees the
    # literal Cookie header goes out on every request, no domain-matching
    # ambiguity possible.
    session.headers["Cookie"] = f"PHPSESSID={args.phpsessid}; security=low"

    print("=" * 70)
    print("STEP 1: What security level is this PHPSESSID ACTUALLY running at?")
    print("=" * 70)
    level, resp = get_security_level(session)
    if level is None:
        print(f"Could not determine security level (HTTP {resp.status_code}, "
              f"final URL: {resp.url}).")
        print()
        print("Diagnostics:")
        print(f"  Cookie header actually sent: {session.headers.get('Cookie')!r}")
        print(f"  Response history (redirects followed): "
              f"{[r.status_code for r in resp.history]} -> final {resp.status_code}")
        set_cookie_hdrs = [r.headers.get('Set-Cookie') for r in ([*resp.history, resp]) if r.headers.get('Set-Cookie')]
        if set_cookie_hdrs:
            print(f"  DVWA sent back its own Set-Cookie header(s) during this "
                  f"request: {set_cookie_hdrs}")
            print(f"  ^^^ If any of these show a DIFFERENT PHPSESSID than the "
                  f"one you passed in, DVWA is regenerating the session ID on "
                  f"login (common session-fixation protection) -- the value "
                  f"you copied from the browser BEFORE the page finished "
                  f"redirecting after login is already stale. Reload the "
                  f"DVWA page in your browser once more after logging in, "
                  f"THEN copy PHPSESSID, and try again.")
        else:
            print(f"  No Set-Cookie header came back at all -- DVWA isn't "
                  f"trying to give you a new session, it's just not "
                  f"recognizing this one as authenticated. Possible causes: "
                  f"(a) the dvwa container was restarted/recreated after you "
                  f"logged in, which wipes all server-side PHP session "
                  f"storage even though the cookie value looks unchanged -- "
                  f"check 'docker compose ps' for a recent restart time on "
                  f"the dvwa service; (b) a stray character got included "
                  f"when copying the cookie value (trailing space, quote "
                  f"mark, etc.) -- try re-copying it carefully.")
        print()
        print(f"First 300 chars of the response body, for a sanity check:")
        print(f"  {resp.text[:300]!r}")
        sys.exit(1)
    print(f"Server-side security level for this session: '{level}'")
    if level != "low":
        print(f"^^^ THIS IS LIKELY THE ANSWER. DVWA is running at '{level}', "
              f"not 'low'. A 'security=low' cookie in the sample JSON does "
              f"NOT set this -- DVWA never reads a cookie by that name. "
              f"Every SQLi/LFI/CRLF finding will legitimately fail to "
              f"reproduce until this is actually 'low' for this session.")
    else:
        print("Security level is genuinely 'low' for this session -- good, "
              "that part checks out.")

    if args.fix_security and level != "low":
        print()
        print("=" * 70)
        print("Submitting the real Security form to force this session to 'low'...")
        print("=" * 70)
        set_security_low(session)
        level, _ = get_security_level(session)
        print(f"Security level after fix attempt: '{level}'")

    print()
    print("=" * 70)
    print("STEP 2: Raw boolean-based differential probe (no sqlmap involved)")
    print("=" * 70)
    for path in ("/vulnerabilities/sqli/", "/vulnerabilities/sqli_blind/"):
        result = boolean_probe(session, path)
        verdict = "LOOKS INJECTABLE" if result["looks_injectable"] else "does NOT look injectable"
        print(f"{path}: base={result['base_len']}b true={result['true_len']}b "
              f"false={result['false_len']}b  ->  {verdict}")

    print()
    print("If both probes say 'does NOT look injectable' even after "
          "--fix-security, that's a genuine, correct negative -- not a bug "
          "in Odin's pipeline. If they say 'LOOKS INJECTABLE' here but Odin "
          "still reports FALSE_POSITIVE/UNVERIFIABLE, that IS a real bug "
          "worth reporting back with this script's output attached.")


if __name__ == "__main__":
    main()
