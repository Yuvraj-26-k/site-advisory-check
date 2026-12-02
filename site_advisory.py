"""Check an authorized website's advertised software against NVD."""
import argparse
import json
import os
import re
import sys
from urllib import error, parse, request

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PRODUCTS = {
    "apache": ("apache", "http_server"),
    "nginx": ("f5", "nginx"),
    "microsoft-iis": ("microsoft", "internet_information_services"),
}
PRODUCT_VERSION = re.compile(r"^([a-z-]+)/([0-9]+(?:\.[0-9]+){1,3})(?=\s|$)", re.I)


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def presented_cpe(server):
    match = PRODUCT_VERSION.match(server)
    if match and match[1].lower() in PRODUCTS:
        vendor, product = PRODUCTS[match[1].lower()]
        return f"cpe:2.3:a:{vendor}:{product}:{match[2]}:*:*:*:*:*:*:*"
    return None


def inspect_website(url):
    address = parse.urlsplit(url)
    if address.scheme not in ("http", "https") or not address.hostname or address.username is not None:
        raise ValueError("Use a full HTTP or HTTPS URL without credentials.")
    opener = request.build_opener(NoRedirect())
    probe = request.Request(url, method="HEAD")
    try:
        response = opener.open(probe, timeout=15)
    except error.HTTPError as http_response:
        response = http_response
    with response:
        return response.code, response.headers.get("Server", "")


def advisories(cpe):
    start = 0
    entries = {}
    api_key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    while True:
        query = parse.urlencode({"cpeName": cpe, "startIndex": start}) + "&isVulnerable"
        with request.urlopen(request.Request(f"{NVD}?{query}", headers=headers), timeout=30) as response:
            page = json.load(response)
        records = page["vulnerabilities"]
        for record in records:
            cve = record["cve"]
            identifier = cve["id"]
            entries[identifier] = {"id": identifier, "url": f"https://nvd.nist.gov/vuln/detail/{identifier}"}
        start += len(records)
        if start >= page["totalResults"]:
            return [entries[key] for key in sorted(entries)]
        if not records:
            raise ValueError("NVD returned an incomplete result page.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", nargs="?", help="HTTP(S) URL you are authorized to check")
    parser.add_argument("--json", action="store_true", help="Write a machine-readable report")
    args = parser.parse_args()
    url = args.url
    if not url and sys.stdin.isatty() and not args.json:
        print("+------------------------------+\n|  SITE ADVISORY / NVD LOOKUP  |\n+------------------------------+")
        url = input("Website URL: ").strip()
    if not url:
        parser.error("provide a website URL")
    try:
        status, server = inspect_website(url)
        cpe = presented_cpe(server)
        matches = advisories(cpe) if cpe else []
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"site advisory check: {exc}\n")
    report = {
        "http_status": status,
        "server_header": server,
        "cpe": cpe,
        "assessment": "potential_matches" if matches else "no_matches" if cpe else "unassessed",
        "advisories": matches,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"HTTP {status} | Server header: {ascii(server)}")
        if not cpe:
            print("Unassessed: no supported product and version were advertised.")
        else:
            print(f"{len(matches)} potential NVD matches for {cpe}")
            for match in matches:
                print(match["id"], match["url"])
            print("Confirm exposure against the installed build and vendor advisories.")


if __name__ == "__main__":
    main()
