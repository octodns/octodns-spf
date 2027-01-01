## 1.1.0 - 2026-12-31

Minor:
* Modernize packaging: move build metadata from setup.py into pyproject.toml, remove setup.py; require Python >=3.10 - [#41](https://github.com/octodns/octodns-spf/pull/41)

## v1.0.0 - 2025-05-04 - Long overdue 1.0

* Removes SPF record support
* Requires octoDNS >= 2.0.0

## v0.0.2 - 2023-09-12 - Verification

* octodns.processor.spf.SpfDnsLookupProcessor ported in to this module as
  octodns_spf.SpfDnsLookupProcessor, deprecated the octoDNS core version.
* Add verify_dns_lookups option to SpfSource

## v0.0.1 - 2023-08-21 - Initial (Alpha) Release

It exists
