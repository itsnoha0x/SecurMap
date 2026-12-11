# Network Intelligence

This passive enrichment component adds registration, routing, and published provider
range evidence to **already discovered IP assets**. Call
`enrich_network_intelligence(assets, scan_id)`; it returns shared `Observation`
objects and per-source/per-IP outcomes. It never creates assets or contacts target IPs.

## Sources

- **RDAP**: Uses IANA's IPv4/IPv6 RDAP bootstrap to select a registry, then looks up
  the individual address. It records available network range, network name, registered
  entity names, handle, registry URL, and lookup time. Registration describes network
  allocation evidence; it does not identify the owner of a website or application.
- **BGP**: Uses RIPEstat `network-info` for the containing announced prefix and origin
  ASN, then `as-overview` for available ASN holder descriptions. ASN numbers and
  organisation descriptions are stored in separate fields. Multiple origins remain
  multiple origins; missing information is not inferred.
- **Provider ranges**: Compares IPv4 and IPv6 addresses with Cloudflare's published
  lists and Fastly's official public IP list. The ranges are parsed as IP networks and
  cached in process memory for six hours. Evidence includes provider, matched prefix,
  source URL, and range retrieval timestamp. A match is not proof of customer ownership
  or control.

Each source emits `rdap_registration`, `bgp_routing`, or `provider_range_match`
observations linked to the existing asset ID and scan ID. `observed_at` is left unset
when a provider supplies no evidence timestamp; `collected_at` records collection.
Lookup errors are recorded per source and IP and do not block the other sources or
addresses. HTTP calls use a 10-second client timeout and bounded retries for
transient RDAP/BGP errors. Provider list failures are isolated; if no provider list
can be loaded, that source fails visibly.

Network Intelligence is separate from Service & Technology Identification. The latter
uses Shodan InternetDB to report ports, hostnames, CPEs, CVE identifiers, and tags;
Network Intelligence supplies network registration, routing, and provider-range
context. Neither is active probing or proof that a service is currently reachable.
