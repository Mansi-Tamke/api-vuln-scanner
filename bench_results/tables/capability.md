**Capability comparison. Burp Suite Community appears here only: its automated scanner is a Professional-edition feature, so it cannot take part in an automated accuracy benchmark**

| Capability | This scanner | OWASP ZAP | OFFAT | OFFAT (assisted) | Burp Community |
|---|---|---|---|---|---|
| Automated scanning | yes | yes | yes | yes | no (Pro only) |
| Consumes OpenAPI spec | yes | yes | yes | yes | manual import |
| Authenticated scanning | yes | yes | yes | yes | manual |
| Holds several identities at once | yes | no | no | two actors | manual |
| Discovers which objects exist | yes | no | no | no | manual |
| Learns object ownership | yes | no | no | no | manual |
| Attempts BOLA | yes | no | yes (fuzzed ids) | yes (fuzzed ids) | manual |
| Attempts BFLA | yes | no | partial | yes | manual |
| Needs policy supplied first | no | n/a | n/a | yes | n/a |
| Declares what it did not probe | yes | no | no | no | n/a |
| Evidence per finding | yes | yes | yes | yes | manual |
| Safety policy on destructive calls | yes | no | no | no | n/a |
| Licence | project | Apache-2.0 | MIT | MIT | proprietary, free tier |
