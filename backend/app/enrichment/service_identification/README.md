# Service & Technology Identification

This standalone passive enrichment module queries [Shodan InternetDB](https://internetdb.shodan.io/)
for already-discovered IP assets. InternetDB is a public endpoint and does not require
a Shodan API key. The service sends requests only to InternetDB; it does not contact
the target IPs, scan ports, or perform banner grabbing.

Call `identify_services(assets, scan_id)` with existing `Asset` objects. It ignores
non-IP assets, queries each distinct normalized IP once, and returns a
`ServiceIdentificationResult` containing observations and per-IP outcomes. Existing
assets and Discovery observations are never changed. The scan orchestrator appends
`result.observations` to the Discovery observations after discovery; this module does
not modify Discovery itself.

The module emits observations only for information present in the response:

- `reported_ports`: reported port numbers.
- `hostnames`: hostnames returned by InternetDB.
- `technology`: one observation per CPE. The CPE is retained; vendor, product, and
  version are included only when safely available from a complete CPE 2.3 string.
- `reported_cves`: returned CVE identifiers marked `unverified`; this module does not
  correlate CVEs against NVD or assess severity.
- `service_tags`: InternetDB tags.

Each observation uses the existing `Observation` and `Source` contracts and is linked
to the original IP asset ID and scan ID. `observed_at` is unset because InternetDB
does not provide a per-record observation time; `collected_at` records when SecurMap
received the response. The source is third-party intelligence: it does not prove a
service is currently reachable, that a technology is still present, or that a listed
vulnerability is exploitable.

`ServiceIdentificationResult` distinguishes IPs with useful data (`ips_succeeded`),
successful lookups without useful data (`ips_empty`), and failed requests or invalid
responses (`ips_failed`). The overall status is `partial` when some IP lookups fail
and at least one succeeds or returns empty; it is `failed` when all attempted IPs
fail. HTTP 404 and empty records are treated as empty results. Transport errors,
timeouts, rate limits, and retryable server errors use a short bounded retry policy.

InternetDB's dataset can be incomplete or stale, and the response provides no reliable
freshness timestamp. Keep the collection time and treat all results as reported
evidence that may require later verification.

Run tests from `backend` with:

```bash
python -m pytest
```
