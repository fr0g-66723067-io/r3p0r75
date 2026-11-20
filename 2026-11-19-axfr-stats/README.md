# AXFR campaigns: Tranco top-1M and two nameserver pivots

## 1. Purpose and scope

AXFR is the one DNS operation that returns an entire zone in a single exchange. Whether a
domain permits it is a decision its operator makes, and it is a measurable property: either the
server answers the transfer or it does not. This analysis measures that property — and the
content behind it — over a large, reproducible sample, from one vantage, at one moment, and
records the answer per nameserver rather than per domain so the delegation graph itself can be
examined.

The report answers four questions:

- **Q1 — Permissiveness.** What share of the most-visited registrable domains answers a zone
  transfer, and with what statistical precision? (Sections 5–6.)
- **Q2 — Content and hygiene.** What do the zones that answer contain: how large are they, which
  record types dominate, how much private/loopback addressing leaks into public DNS, and how
  often does a delegation point at a server that is no longer authoritative? (Sections 7–11.)
- **Q3 — Reach of the pivot.** Starting from the nameservers discovered inside those zones, does a
  second scan reach zones the popularity list never contained, and how quickly does that frontier
  exhaust? (Section 3 defines the campaigns; sections 5–6 quantify them.)
- **Q4 — Failure decomposition.** When a transfer does not happen, is the cause policy (refused,
  reset, closed), stale delegation (`notauth`), or transport? (Section 7.)

**Out of scope, by construction.** No exploitation, no authentication testing, no write path:
every request is a read-only AXFR attempt. The measurement is a snapshot, not a longitudinal
trend. It covers IPv4 only where the recorded results show no IPv6 attempts (section 14). It does
not estimate the share of the internet that permits transfers, and it says nothing about names
that never appeared in any campaign's target list.

## 2. Definitions and reporting conventions

A **campaign** is one run of the same tool over a list of names. For every name the tool asks the configured resolvers and then each reported authoritative server for the delegation (recursion disabled), and attempts one AXFR against every address of every reported server. A name is counted once — the last recorded observation — so retries and refetches never inflate a total.

- **Served** means a transfer completed and at least one record was received. It is a property of a name at one moment from one vantage, not a permanent property of the zone.
- **Unresolved** means no usable delegation could be obtained (timeout or SERVFAIL); it is not evidence about transfer policy.
- **Proportions** carry Wilson 95% score intervals, which stay sensible at small counts and at 0%. Two overlapping intervals are not a significance test; the served-rate table adds a pooled two-proportion z-test against the first campaign.
- **Quantiles** are nearest-rank over the observed values (p50 is the median; p90 means 10% of values are at or above it).
- **Percentages** are shares of the stated denominator only. No figure here is extrapolated to the internet as a whole.

## 3. Campaign definitions

A **campaign generation** is a scan whose target list was derived from the previous generation's
captured zones. Hop 0 is the popularity sample; hop 1 and hop 2 are nameserver pivots over the
zones hop 0 and hop 1 served. Each campaign is an independent run: its own target list, its own
result file, its own zone corpus, its own served-zone manifest. The five campaigns in this report:

| campaign | target set | derivation | names | served | records |
|---|---|---|---:|---:|---:|
| `top1m` | registrable domains from a public popularity list (Tranco `L5KW4`, 2026-11-18) | independent sample | 1,000,000 | 9,521 | 14,231,174 |
| `pivot-owners` | the registrable domains that own the nameservers found inside `top1m` zones | 3,536,893 NS records → 119,936 NS targets → 45,158 owner domains, minus 23,161 already covered | 21,997 | 1,208 | 267,308 |
| `pivot-ns-entries` | every nameserver hostname found inside `top1m` zones, queried as a zone name | the same 119,936 NS targets, unfiltered | 119,936 | 835 | 155,578 |
| `hop2-owners` | owner domains of the nameservers found inside hop-1 zones | 74,413 + 49,175 NS records from the hop-1 corpora → 531 new owners after excluding 1,141,304 covered names | 531 | 54 | 13,839 |
| `hop2-ns-entries` | nameserver hostnames from hop-1 zones not already scanned in `pivot-ns-entries` | 15,741 NS targets minus 11,171 already scanned | 4,570 | 22 | 186 |

**Why two target shapes per hop.** An NS record names a host (`ns1.example.co.uk`), not a zone, and
AXFR is a per-zone question. The **owner-domain** pass asks the zone that operates the nameserver;
the **NS-entry** pass asks the nameserver name itself, which is a zone only when it is separately
delegated. The two passes measure different populations: permissiveness among operators
(`pivot-owners`, 5.49%) versus permissiveness among names (`pivot-ns-entries`, 0.70%).

**Runs.** All campaigns ran on 2026-11-19 from an AWS-hosted Linux instance (2 vCPU, 909 MB
RAM) against a VPC resolver, IPv4 only. The main sweep used 160 workers / 300 attempts per second with a 4 s
transfer timeout; the pivots used 64 workers / 300 s⁻¹ with a 6 s timeout (96/400 for the
hop-1 NS-entry pass, where most targets resolve to no nameservers). Served zones were
streamed to disk in full with no record cap, and the closing aggregation was skipped on the
vantage (`--no-summary`, 909 MB) — the aggregation in this report is the offline replay.
Collection revisions: `17ff978e` (main sweep), `b2f785ec` (streaming capture / uncapped
refetch), `69066a25dc` (pivots and hop 2). The tool revision is identified above; the per-stage
operating records are retained with the campaign data.

**Targets are disjoint by construction.** Every pivot target list excludes every name already
scanned by an earlier campaign (the Tranco list, both hop-1 lists, and every served zone). That is
why `top1m` and `pivot-owners` share no served zone, and why the hop-2 yield is small: the frontier
is exhausted, not the rate (section 6).

## 4. Key observations

- **Baseline `top1m`**: 1,000,000 names scanned, 9,521 served (0.95%, 95% CI 0.93–0.97%), 14,231,174 records captured in 9,521 zones.
- **Baseline attempts**: 2,529,042 total; the largest class is `notauth` at 49.7% of attempts, with 0.6% of attempts producing a transfer.
- **Private addressing**: 293,253 of 5,666,924 A/AAAA records in captured zones point into private, loopback or link-local space (5.17%).
- **Largest captured zone**: `nohost.me` with 430,264 records; zones at or above the p90 size hold 95.4% of all captured records.
- **`pivot-owners`**: 21,997 targets → 1,208 served (5.49%); 5.77× the baseline rate, a difference that is highly unlikely under the null (z = +65.3, p <1e-300).
- **`pivot-ns-entries`**: 119,936 targets → 835 served (0.70%); 0.73× the baseline rate, a difference that is highly unlikely under the null (z = -8.7, p 2.2e-18).
- **`hop2-owners`**: 531 targets → 54 served (10.17%); 10.68× the baseline rate, a difference that is highly unlikely under the null (z = +21.8, p 1.8e-105).
- **`hop2-ns-entries`**: 4,570 targets → 22 served (0.48%); 0.51× the baseline rate, a difference unlikely under the null (z = -3.3, p 0.0011).

## 5. Coverage

What was asked versus what could be asked. **Domains** is the number of distinct names in the campaign after last-observation deduplication. **With nameservers** counts names for which at least one authoritative server was reported — the only names on which a transfer can be attempted at all. **Unresolved** counts names where delegation lookup itself failed; a large unresolved share measures the resolver and the name, not transfer policy. **Attempts/domain** shows how many transfer attempts a typical name generated (one per server address; p50/p90 are nearest-rank).

| campaign | domains | with nameservers | unresolved | attempts | attempts/domain (p50 / p90) |
|---|---:|---:|---:|---:|---:|
| top1m | 1,000,000 | 972,387 | 2,804 | 2,529,042 | 2 / 4 |
| pivot-owners | 21,997 | 17,812 | 497 | 48,248 | 2 / 4 |
| pivot-ns-entries | 119,936 | 3,632 | 3,515 | 8,325 | 0 / 0 |
| hop2-owners | 531 | 432 | 12 | 1,079 | 2 / 4 |
| hop2-ns-entries | 4,570 | 132 | 94 | 299 | 0 / 0 |

`top1m`: 97.2% of names had a usable delegation; 2,804 names (0.28%) stayed unresolved; attempts per name averaged 2.53.

`pivot-owners`: 81.0% of names had a usable delegation; 497 names (2.26%) stayed unresolved; attempts per name averaged 2.19.

`pivot-ns-entries`: 3.0% of names had a usable delegation; 3,515 names (2.93%) stayed unresolved; attempts per name averaged 0.07.

`hop2-owners`: 81.4% of names had a usable delegation; 12 names (2.26%) stayed unresolved; attempts per name averaged 2.03.

`hop2-ns-entries`: 2.9% of names had a usable delegation; 94 names (2.06%) stayed unresolved; attempts per name averaged 0.07.

Attempts by address family: top1m v4=2,529,042 v6=0 · pivot-owners v4=48,248 v6=0 · pivot-ns-entries v4=8,325 v6=0 · hop2-owners v4=1,079 v6=0 · hop2-ns-entries v4=299 v6=0.

## 6. Served rate and campaign comparison

The served rate is the share of **scanned names** that answered a transfer. The interval is the Wilson 95% score interval. The last two columns compare each campaign with the first: a pooled two-proportion z-test and its two-sided p-value; the sign of z says whether the campaign served more (+) or fewer (−) of its names than the baseline.

| campaign | served | rate | 95% CI | vs baseline z | p |
|---|---:|---:|---|---:|---:|
| top1m | 9,521 | 0.952% | 0.933–0.971% | — | — |
| pivot-owners | 1,208 | 5.492% | 5.198–5.801% | +65.3 | <1e-300 |
| pivot-ns-entries | 835 | 0.696% | 0.651–0.745% | -8.7 | 2.2e-18 |
| hop2-owners | 54 | 10.169% | 7.878–13.033% | +21.8 | 1.8e-105 |
| hop2-ns-entries | 22 | 0.481% | 0.318–0.728% | -3.3 | 0.0011 |

Read the rate with its denominator: the smallest campaign here (`hop2-owners`) served 10.17% of 531 names — 54 zones — while the baseline (`top1m`) served 0.95% of 1,000,000 names. Similar rates across campaigns indicate similar transferability in the sampled sets; a rate difference indicates the selection changed. Neither says anything about zones that never appeared in any target list.

## 7. Attempt outcomes

Every attempt ends in exactly one class. **served** — the transfer completed. **refused** — the server answered REFUSED. **reset** / **eof** — the server closed the TCP stream (a policy answer, indistinguishable from a middlebox in this data). **notauth** — an rcode other than NOERROR/REFUSED, typically NOTAUTH: the delegation names a server that no longer holds the zone. **no-soa** — the transfer started but no SOA arrived. **timeout** / **unreachable** / **conn-refused** — transport failures. **error** — unclassified. Shares are of all attempts in the campaign.

| campaign | class | attempts | share |
|---|---|---:|---:|
| top1m | notauth | 1,258,183 | 49.75% |
| top1m | refused | 638,245 | 25.24% |
| top1m | reset | 363,072 | 14.36% |
| top1m | eof | 114,025 | 4.51% |
| top1m | no-soa | 75,530 | 2.99% |
| top1m | timeout | 57,808 | 2.29% |
| top1m | served | 15,887 | 0.63% |
| top1m | conn-refused | 4,840 | 0.19% |
| top1m | unreachable | 1,358 | 0.05% |
| top1m | error | 94 | 0.00% |
| pivot-owners | refused | 20,547 | 42.59% |
| pivot-owners | notauth | 18,772 | 38.91% |
| pivot-owners | eof | 2,650 | 5.49% |
| pivot-owners | served | 1,869 | 3.87% |
| pivot-owners | timeout | 1,754 | 3.64% |
| pivot-owners | reset | 1,476 | 3.06% |
| pivot-owners | no-soa | 774 | 1.60% |
| pivot-owners | conn-refused | 223 | 0.46% |
| pivot-owners | unreachable | 172 | 0.36% |
| pivot-owners | error | 11 | 0.02% |
| pivot-ns-entries | notauth | 2,529 | 30.38% |
| pivot-ns-entries | refused | 2,064 | 24.79% |
| pivot-ns-entries | served | 1,548 | 18.59% |
| pivot-ns-entries | eof | 980 | 11.77% |
| pivot-ns-entries | no-soa | 787 | 9.45% |
| pivot-ns-entries | timeout | 259 | 3.11% |
| pivot-ns-entries | reset | 61 | 0.73% |
| pivot-ns-entries | conn-refused | 60 | 0.72% |
| pivot-ns-entries | unreachable | 36 | 0.43% |
| pivot-ns-entries | error | 1 | 0.01% |
| hop2-owners | notauth | 495 | 45.88% |
| hop2-owners | refused | 400 | 37.07% |
| hop2-owners | served | 90 | 8.34% |
| hop2-owners | eof | 44 | 4.08% |
| hop2-owners | timeout | 23 | 2.13% |
| hop2-owners | reset | 21 | 1.95% |
| hop2-owners | conn-refused | 3 | 0.28% |
| hop2-owners | no-soa | 3 | 0.28% |
| hop2-ns-entries | notauth | 129 | 43.14% |
| hop2-ns-entries | refused | 86 | 28.76% |
| hop2-ns-entries | served | 39 | 13.04% |
| hop2-ns-entries | eof | 26 | 8.70% |
| hop2-ns-entries | timeout | 9 | 3.01% |
| hop2-ns-entries | conn-refused | 6 | 2.01% |
| hop2-ns-entries | no-soa | 2 | 0.67% |
| hop2-ns-entries | unreachable | 2 | 0.67% |

`top1m`: 49.7% of attempts reached a server that no longer holds the zone (`notauth`), 44.1% were policy-shaped closes (`refused` + `reset` + `eof`), and 0.6% produced a transfer.
`pivot-owners`: 38.9% of attempts reached a server that no longer holds the zone (`notauth`), 51.1% were policy-shaped closes (`refused` + `reset` + `eof`), and 3.9% produced a transfer.
`pivot-ns-entries`: 30.4% of attempts reached a server that no longer holds the zone (`notauth`), 37.3% were policy-shaped closes (`refused` + `reset` + `eof`), and 18.6% produced a transfer.
`hop2-owners`: 45.9% of attempts reached a server that no longer holds the zone (`notauth`), 43.1% were policy-shaped closes (`refused` + `reset` + `eof`), and 8.3% produced a transfer.
`hop2-ns-entries`: 43.1% of attempts reached a server that no longer holds the zone (`notauth`), 37.5% were policy-shaped closes (`refused` + `reset` + `eof`), and 13.0% produced a transfer.

A high `notauth` share is a delegation-hygiene signal: the parent still points at a server that does not consider itself authoritative for the child. It is independent of whether the operator would allow a transfer.

## 8. Attempt latency

Elapsed time per attempt, in milliseconds, from connect to the last record or error. Quantiles are nearest-rank. Fast percentiles are refusals and resets; the tail is dominated by the per-transfer timeout and by short reads, so p99 approximates the configured budget rather than network distance.

| campaign | p50 ms | p90 ms | p99 ms |
|---|---:|---:|---:|
| top1m | 4 | 254 | 4,000 |
| pivot-owners | 184 | 469 | 6,000 |
| pivot-ns-entries | 173 | 479 | 6,000 |
| hop2-owners | 45 | 272 | 6,000 |
| hop2-ns-entries | 120 | 269 | 6,000 |

The medians separate the two classes of answer: a campaign with most attempts refused in tens of milliseconds has a low p50, while a campaign whose attempts mostly reach unresponsive servers moves its median toward the timeout.

## 9. Served zone size and content

Only served zones are measured here; the columns come from the captured zone files. **Records** is the total RR count across captured zones; **p50/p90 records** describe the typical zone size and the large-zone tail; **max** is the largest single zone. **Owner names (sum)** adds each zone's distinct owner names; the same name can appear in several zones, so it is a size measure, not a unique name count. **Private A/AAAA** counts address records in RFC 1918, loopback, link-local or unspecified space. **Corpus** is the on-disk size of the captured files.

| campaign | zones | records | p50 records | p90 records | max | owner names (sum) | private A/AAAA | corpus |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| top1m | 9,521 | 14,231,174 | 43 | 527 | 430,264 | 8,071,391 | 293,253 | 1.1 GiB |
| pivot-owners | 1,208 | 267,308 | 36 | 270 | 65,008 | 180,899 | 10,786 | 17.8 MiB |
| pivot-ns-entries | 835 | 155,578 | 5 | 15 | 130,227 | 98,479 | 10,235 | 7.1 MiB |
| hop2-owners | 54 | 13,839 | 29 | 250 | 4,332 | 5,755 | 158 | 825.6 KiB |
| hop2-ns-entries | 22 | 186 | 5 | 20 | 46 | 72 | 1 | 12.4 KiB |

`top1m`: the median captured zone holds 43 records and the p90 zone 527; zones at or above p90 hold 95.4% of all captured records. The largest is `nohost.me` (430,264 records). 5.17% of its A/AAAA records are private or loopback.
`pivot-owners`: the median captured zone holds 36 records and the p90 zone 270; zones at or above p90 hold 79.0% of all captured records. The largest is `com.do` (65,008 records). 7.91% of its A/AAAA records are private or loopback.
`pivot-ns-entries`: the median captured zone holds 5 records and the p90 zone 15; zones at or above p90 hold 97.3% of all captured records. The largest is `fr.nf` (130,227 records). 14.30% of its A/AAAA records are private or loopback.
`hop2-owners`: the median captured zone holds 29 records and the p90 zone 250; zones at or above p90 hold 83.5% of all captured records. The largest is `gob.do` (4,332 records). 8.39% of its A/AAAA records are private or loopback.
`hop2-ns-entries`: the median captured zone holds 5 records and the p90 zone 20; zones at or above p90 hold 48.4% of all captured records. The largest is `nobulus.com` (46 records). 1.64% of its A/AAAA records are private or loopback.

## 10. Record types across captured zones

Every record in every captured zone, summed across campaigns. Signed zones inflate `RRSIG`, `NSEC` and `NSEC3`; those types measure DNSSEC deployment, not content. `A`/`AAAA`/`CNAME` describe hosts, `NS` the delegation graph, `MX`/`TXT` mail and policy, `SRV` service discovery. The top 15 types are shown; the rest are long-tail.

| type | records |
|---|---:|
| A | 5,761,468 |
| NS | 3,694,849 |
| RRSIG | 2,028,225 |
| NSEC | 1,502,821 |
| CNAME | 604,171 |
| TXT | 340,777 |
| MX | 263,089 |
| AAAA | 115,358 |
| SRV | 113,121 |
| NSEC3 | 107,818 |
| CAA | 45,208 |
| HINFO | 30,925 |
| SOA | 23,280 |
| DS | 17,241 |
| HTTPS | 8,381 |

The five largest types account for 92.7% of all 14,668,085 captured records.

## 11. Served rate by last label (baseline)

The last label of each name (`.com`, `.ru`, …) is used as a coarse TLD proxy — it is not a public suffix and will merge `co.uk` into `uk`. Only labels with at least 100 scanned names are listed, otherwise the interval dominates the estimate. The table is sorted by scanned names, so it describes the largest communities first, not the most permissive TLDs.

| TLD | attempted | served | rate | 95% CI |
|---|---:|---:|---:|---:|
| com | 421,990 | 2,201 | 0.52% | 0.50–0.54% |
| net | 46,287 | 841 | 1.82% | 1.70–1.94% |
| org | 41,561 | 289 | 0.70% | 0.62–0.78% |
| uk | 33,246 | 70 | 0.21% | 0.17–0.27% |
| ru | 31,761 | 1,224 | 3.85% | 3.65–4.07% |
| de | 30,259 | 130 | 0.43% | 0.36–0.51% |
| nl | 17,529 | 79 | 0.45% | 0.36–0.56% |
| jp | 16,621 | 169 | 1.02% | 0.88–1.18% |
| br | 15,220 | 341 | 2.24% | 2.02–2.49% |
| it | 15,137 | 89 | 0.59% | 0.48–0.72% |
| in | 11,320 | 191 | 1.69% | 1.47–1.94% |
| cn | 11,090 | 31 | 0.28% | 0.20–0.40% |

Among these labels the highest served rate is `.ru` at 3.85% and the lowest `.uk` at 0.21%; the baseline overall is 0.95%.

## 12. Nameserver concentration

Attempts are attributed to the server hostname they targeted, so this table measures where the scanning pressure (and the answering policy) sits. A low top-10 share means attempts are spread across many operators; a high share means a handful of fleets — parking, aftermarket, registrar DNS — answer for most of the target set.

| campaign | nameserver | attempts | share of attempts |
|---|---|---:|---:|
| top1m | dns1.registrar-servers.com | 8,133 | 0.32% |
| top1m | dns2.registrar-servers.com | 8,129 | 0.32% |
| top1m | a.share-dns.com | 6,644 | 0.26% |
| top1m | b.share-dns.net | 6,561 | 0.26% |
| top1m | ns2.dns-parking.com | 5,842 | 0.23% |
| top1m | ns1.dns-parking.com | 5,684 | 0.22% |
| top1m | vip4.alidns.com | 4,464 | 0.18% |
| top1m | vip3.alidns.com | 4,434 | 0.18% |
| top1m | ns4-l2.nic.ru | 3,797 | 0.15% |
| top1m | ns8-l2.nic.ru | 3,666 | 0.14% |
| pivot-owners | ns4-l2.nic.ru | 152 | 0.32% |
| pivot-owners | ns8-l2.nic.ru | 149 | 0.31% |
| pivot-owners | ns1.afternic.com | 137 | 0.28% |
| pivot-owners | ns2.afternic.com | 137 | 0.28% |
| pivot-owners | ns4-cloud.nic.ru | 115 | 0.24% |
| pivot-owners | ns8-cloud.nic.ru | 115 | 0.24% |
| pivot-owners | dns1.registrar-servers.com | 101 | 0.21% |
| pivot-owners | dns2.registrar-servers.com | 101 | 0.21% |
| pivot-owners | ns1.host-h.net | 101 | 0.21% |
| pivot-owners | ns2.he.net | 101 | 0.21% |
| pivot-ns-entries | ns1.afternic.com | 273 | 3.28% |
| pivot-ns-entries | ns2.afternic.com | 273 | 3.28% |
| pivot-ns-entries | ns1.parkingcrew.net | 158 | 1.90% |
| pivot-ns-entries | ns2.parkingcrew.net | 158 | 1.90% |
| pivot-ns-entries | nsg1.namebrightdns.com | 149 | 1.79% |
| pivot-ns-entries | nsg2.namebrightdns.com | 149 | 1.79% |
| pivot-ns-entries | ns1.abovedomains.com | 103 | 1.24% |
| pivot-ns-entries | ns2.abovedomains.com | 103 | 1.24% |
| pivot-ns-entries | ns1.namefind.com | 55 | 0.66% |
| pivot-ns-entries | ns2.namefind.com | 55 | 0.66% |
| hop2-owners | dns1.registrar-servers.com | 8 | 0.74% |
| hop2-owners | dns2.registrar-servers.com | 8 | 0.74% |
| hop2-owners | a.dns.br | 4 | 0.37% |
| hop2-owners | b.dns.br | 4 | 0.37% |
| hop2-owners | c.dns.br | 4 | 0.37% |
| hop2-owners | d.dns.br | 4 | 0.37% |
| hop2-owners | e.dns.br | 4 | 0.37% |
| hop2-owners | f.dns.br | 4 | 0.37% |
| hop2-owners | a.lactld.org | 3 | 0.28% |
| hop2-owners | a.sec.dns.br | 3 | 0.28% |
| hop2-ns-entries | ns1.afternic.com | 6 | 2.01% |
| hop2-ns-entries | ns2.afternic.com | 6 | 2.01% |
| hop2-ns-entries | dns1.planetahosting.cl | 4 | 1.34% |
| hop2-ns-entries | dns2.planetahosting.cl | 4 | 1.34% |
| hop2-ns-entries | dns3.planetahosting.cl | 4 | 1.34% |
| hop2-ns-entries | dns4.planetahosting.cl | 4 | 1.34% |
| hop2-ns-entries | ns1.virtono.com | 4 | 1.34% |
| hop2-ns-entries | ns2.virtono.com | 4 | 1.34% |
| hop2-ns-entries | ns3.virtono.com | 4 | 1.34% |
| hop2-ns-entries | ns4.virtono.com | 4 | 1.34% |

Top-10 nameserver share of attempts: top1m 2.3% · pivot-owners 2.5% · pivot-ns-entries 17.7% · hop2-owners 4.3% · hop2-ns-entries 14.7%.

Concentration ranges from 2.3% (`top1m`) to 17.7% (`pivot-ns-entries`) in this set. A low share means attempts are spread across many independent operators; a high share means the target list is dominated by a few fleets — registrars, parking or aftermarket DNS — which answer for most of the names.

## 13. Data provenance and reproducibility

**Inputs.** Every number in this report comes from five results sets and five zone corpora, all
retained outside this document with the sha256 digests recorded below.

| campaign | rows | targets | results sha256 (prefix) | zone corpus sha256 (prefix) |
|---|---:|---:|---|---|
| `top1m` | 1,028,766 | 1,000,000 | `3b94b630…` | `83d30326…` |
| `pivot-owners` | 21,997 | 21,997 | `2acd2835…` | `56fdb922…` |
| `pivot-ns-entries` | 119,936 | 119,936 | `be247523…` | `25df608b…` |
| `hop2-owners` | 531 | 531 | `0e693a55…` | `ae907d5c…` |
| `hop2-ns-entries` | 4,570 | 4,570 | `53246b98…` | `bf2db85c…` |

**Rows versus targets.** `rows` counts every recorded row, including the rows a retry pass
appends; `targets` counts distinct names. The two differ only for `top1m`, whose discovery
failures were retried (1,028,766 rows over 1,000,000 names); the pivot campaigns completed in one
pass, so their row count equals their target count.

Full digests, byte sizes and the per-campaign extraction commands are retained with the
campaign records; the tables in this report are reproducible from the stated inputs and
revision.

**Aggregation rules.** The recorded result rows are replayed with the LAST row per domain: a retry pass
appends a newer row, and only the newest observation counts. The replay is two-pass and
offset-based, so a million-row campaign is aggregated in one domain→offset map rather than a row
set. Served zones are counted from the captured files; a served row whose file is absent is
reported as missing rather than as an empty zone. Content columns (records, owner names, private
addresses, bytes, record types) come from reading the captured files, not from the result rows.

**Statistics.** Proportions use Wilson 95% score intervals (behaviour at small counts and at 0%
is why not the normal approximation). Campaign comparisons use a pooled two-proportion z-test
against the first campaign; the p-values are unadjusted for multiplicity and should be read as
effect-size descriptors. Quantiles are nearest-rank. The concentration measure is the share of
attempts attributed to the ten busiest nameserver hostnames.

**Environment and its consequences.** The vantage has 909 MB RAM, so the sweeps wrote rows and
zones only (`--no-summary`) and this aggregation ran offline; zones were streamed to disk rather
than buffered, which is why an unlimited capture was possible. The vantage has no IPv6 route, and
the recorded results contain no IPv6 attempts (section 14).

**Regenerating.** The generator takes the five result files plus their zone directories and
writes this report's tables and computed text; it contacts nothing. The editorial sections (1, 3,
13 and 15) are not produced by it. The statistical aggregates can be recomputed from the same
inputs at the stated revision.

## 14. Limitations

- **One vantage, one moment.** A zone that allows transfers only from allow-listed clients is recorded as refused; the same zone may serve a researcher whose address is allow-listed.
- **Target lists are samples.** Each campaign's list was chosen by the operator for that run; none is a census of the DNS, and a name absent from every list is invisible to this report.
- **Address family.** The recorded results contain no IPv6 attempts, so the served rates describe IPv4 only. This reflects what these campaigns attempted, not a finding about IPv6 reachability.
- **Comparisons are exploratory.** The p-values are unadjusted for the number of tests; treat them as effect-size descriptors rather than confirmatory inference.
- **Truncation.** A captured zone is capped only by the operator's `--max-records`; zones that hit the cap are marked and refetched with a larger cap, and the report measures what is on disk.
- **"Owner names (sum)"** adds each zone's distinct owner names; the same name can appear in several zones, so it is a size measure rather than a unique count.
- **No extrapolation.** Every percentage is of the stated denominator; nothing here estimates the share of the internet that permits transfers.

## 15. Security implications of AXFR exposure

A zone transfer is not an exploit. It is an authoritative server performing the operation the
AXFR protocol defines: returning every record of a zone to whoever asked. What makes it a security
question is the asymmetry it creates. DNS is otherwise an interrogative protocol — a client asks
one name at a time, and a complete map costs a guess list, a certificate-transparency walk and
whatever the parent zone leaks. One successful AXFR replaces all of that with a single, atomic,
internally consistent answer.

### 15.1 What one transfer hands over

The record set is the organisation's DNS inventory, not the subset that happens to be referenced
by public pages:

- **Every owner name**, including names that resolve but are never linked: administrative,
  staging, VPN, CI, monitoring and partner-integration hostnames are exactly the names operators
  assume nobody will guess. A transfer makes guessing unnecessary.
- **Addressing and topology**: A/AAAA values, CNAME targets, MX and SRV records reveal hosting
  providers, load balancers, directory services and mail gateways, and the delegation graph shows
  which servers are actually authoritative — including secondaries that may be reachable where the
  primary is not.
- **Mail and policy posture**: MX, SPF-style TXT, DKIM selectors and DMARC-adjacent records give a
  sending architecture map, and the presence or absence of policy records says how forgeable the
  domain is.
- **Third-party attestations and secrets-in-TXT**: `TXT` records commonly carry SaaS verification
  tokens, which enumerate the tenants and platforms an organisation uses. These are not
  credentials, but they are a reliable vendor inventory and, in misconfigured cases, a pivot into
  that vendor's tenant-confirmation flow.
- **Subdomain-takeover surface**: the takeover case is a name whose A, CNAME or NS target still
  resolves to a third-party service the organisation no longer controls — an unregistered provider
  hostname, or a provider account that can be re-claimed — and a transfer exposes every such
  pointer at once. That is distinct from the `notauth` condition measured in this study: a `notauth`
  answer mostly means the delegated server no longer considers itself authoritative (an old
  provider, a retired TLD segment server), which is a **delegation-maintenance** signal, not by
  itself a takeover vector.
- **Internal addressing**: 293,253 of 5,666,924 captured A/AAAA records (5.17%) pointed at private,
  loopback or link-local space. Those records are not reachable from outside, but they disclose the
  internal addressing plan and confirm a hybrid or split-horizon topology that is leaking.
- **DNSSEC enumeration**: where zones are signed, NSEC/NSEC3 records travel with the transfer. The
  corpus contains 2,028,225 RRSIG, 1,502,821 NSEC and 107,818 NSEC3 records — an NSEC chain
  enumerates names by construction, so signed zones hand over the enumeration that DNSSEC walking
  would otherwise require many queries to assemble.

### 15.2 Why "DNS is public anyway" understates it

Individually, each record is answerable to anyone who guesses the name. The difference is scale,
completeness and detectability:

- **Completeness.** A query-driven inventory is bounded by the guess list. A transfer is bounded by
  the zone, so names the operator never published anywhere appear in it.
- **Cost and signal.** Guessing a million labels produces a loud pattern a sensor can alert on.
  One AXFR is a single connection and a single log line on the authoritative server — and, in
  practice, rarely monitored.
- **Consistency.** A transfer is a coherent snapshot of delegation and addressing, which is what
  makes it useful for correlating a takeover candidate with the mail and hosting architecture in
  the same pass, rather than stitching partial answers from several scans.

### 15.3 Exposure is a posture signal, not just a leak

The served rate itself is a data point about operational maturity. In this study 9,521 of
1,000,000 scanned registrable domains served a transfer (0.95%), and the same population showed a
49.7% `notauth` share and 5.17% private addressing inside captured zones. These three figures count
different things, so this data cannot establish a per-operator correlation; they are consistent,
however, with the reading that estates which leave transfers open are the ones not actively
maintained at the DNS layer. If that holds, AXFR permissiveness is a cheap proxy for exactly the
population where stale delegation and dangling CNAMEs survive long enough to matter.

That proxy cuts both ways when the data is published. This report deliberately measures an
aggregate and names zones only as size and type examples; publishing a per-zone annex of
permissive zones would convert a posture measurement into a target list and would outlive any
individual remediation.

### 15.4 What an operator should do

1. **Disable transfer on authoritative servers that have no secondaries.** This is the default in
   modern DNS software, but the 0.95% served rate shows it is still not the universal default in
   deployed estates.
2. **Where secondaries exist, restrict by ACL and authenticate with TSIG.** `allow-transfer`
   should name the secondary addresses (and ideally the key), never `any`. Verify from an external
   address that the restriction holds — an ACL that is right in the config and wrong in the
   running instance is the common failure.
3. **Keep delegation current.** The `notauth` share is a maintenance signal: remove NS targets that
   no longer host the zone, and do not leave dangling nameservers behind a decommissioned
   provider.
4. **Split internal names out of the public zone.** RFC 1918 values inside a public zone are both
   an information leak and a symptom that the public and internal views were built from the same
   data.
5. **Alert on AXFR.** The operation is rare in normal operation; a transfer from an address that
   is not a configured secondary is a high-signal event.
6. **Treat the zone as an inventory you are publishing.** If a name would be sensitive in a
   hostname scraper's hands, it is equally sensitive in a zone transfer — and, if the zone is
   signed, possibly in an NSEC walk as well.

### 15.5 How to read this report defensively

The served zones in this study are an inventory of transfer policy at one moment, not a list of
compromises. For a defender the actionable output is the aggregate: how much of the population
leaves transfers open, what those zones contain, and how far a nameserver pivot reaches. For a
researcher the useful discipline is the one applied here — read-only transfers, no content stored
beyond what the measurement needs, and publication at the level of statistics rather than
per-zone exposure.
