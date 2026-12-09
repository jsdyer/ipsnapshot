# IP Snapshot

<!-- coolcode:guide -->
Open an address from ASN Canada or enter a public IP. Choose Look up for InternetDB observations, or follow a link to an existing VirusTotal report. IPv4 addresses also have GreyNoise and DShield links. Each site receives the address only when you open its link. Neither missing reports nor exposed services establish whether an address is safe.
<!-- /coolcode:guide -->

A browser-only CoolCode tool for reading Shodan InternetDB’s published observations associated with one public IP address. Includes conventional port labels, reported hostnames, fingerprints, CVE references and a local JSON export.

Linked addresses use a fragment such as [8.8.8.8](https://coolcode.ca/ipsnapshot/#ip=8.8.8.8). The fragment fills the input without an InternetDB lookup. A shared URL can expose its address to readers and browser history. An explicit DShield link sends the selected IPv4 address to SANS. The RPKI link opens a separate routing check.

## Build and test

```sh
python3 scripts/build.py
node --test tests/*.test.mjs
python3 -m http.server --directory dist 8000
```

The form sends the submitted address directly to InternetDB. It never connects to the target IP. Lookup time is the time the app fetched the record. InternetDB does not provide per-observation scan timestamps. Ports, fingerprints and CVEs describe source observations and associations, with coverage and freshness varying by address. Port labels are conventional, not service detection.

[InternetDB](https://internetdb.shodan.io/) is published by Shodan. The [free service](https://blog.shodan.io/introducing-the-internetdb-api/) is for noncommercial use. The app contains no mirror or preloaded exposure data. Conventional port references are informed by the [IANA service registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml).

## Illustrated privacy guide

[What does my IP reveal?](https://coolcode.ca/ipsnapshot/privacy/) compares four fictional pairs of visits. Example addresses come from documentation ranges. The guide has no network lookup, analytics script, form or saved visitor state. Its URL fragment selects a story. As with any static page, the host receives normal page requests. Printing includes all four explanations, which are also readable without JavaScript.

Edit the text and references in `web/privacy/index.html`, the fictional visits in `web/privacy/privacy.js`, and the layout in `web/privacy/privacy.css`. Match each story ID to its fragment link and example pair. Build as above and visit `/privacy/` on the local server. Run `node --test tests/privacy.test.mjs` and check print preview. Push to main to publish through the existing Pages workflow.

The server adapters in integrations/reports.mjs are tested with fixtures and stay outside the published site. The live interface offers ordinary links. Review each reply separately before connecting a summary. Apply provider limits, restrict eligible addresses as agreed, require a deliberate click, show source and observation date, and keep replies out of storage and exports. Reserve GREYNOISE_API_KEY and VIRUSTOTAL_API_KEY for server secrets if approved.
