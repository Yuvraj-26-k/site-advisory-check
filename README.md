# Site Advisory Check

Review potential CVEs from a website's advertised Apache, nginx, or IIS version. Use it on sites you are authorized to assess.

```powershell
python site_advisory.py https://example.com --json
python site_advisory.py
```

The checker sends one HTTP HEAD request and leaves redirects unfollowed. It maps a supported Server header version to a CPE and queries the [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities). Set `NVD_API_KEY` in your environment if needed for API usage. The NVD receives the CPE.

Results are leads for manual verification. A proxy, hidden version, package backport, configuration prerequisite, or advisory without applicable CPE data can change the result. An empty or unassessed report does not establish that a site is secure.
