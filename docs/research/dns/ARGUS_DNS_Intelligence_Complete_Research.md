# ARGUS — DNS Intelligence: Comprehensive Technical Research & Architecture Blueprint

**Research date:** 15 November 2026  
**Document type:** Research-first engineering reference; not an existing-codebase audit  
**Project:** ARGUS — Reconnaissance and Threat Intelligence Platform  
**Audience:** Security researchers, analysts, application developers, and system architects  
**Status:** Research baseline / proposed implementation design  

> **Scope and accuracy notice.** This document synthesizes primary DNS standards, vendor and open-source documentation, and security research. No practical effort can survey the entire internet or guarantee every product and standard has been covered. Features, library support, API access, quotas, and licensing can change; verify them at implementation time. The architecture below is a **proposal**, not a claim about the existing Argus repository. No live scanning or performance benchmarking was performed for this report. The illustrative `example.com` and `.test` names are examples, not evidence from observed hosts.
>
> **Authorized use.** DNS queries and passive research are often low impact, but high-volume enumeration, zone-transfer testing, internal DNS telemetry, registration data, and follow-on network probing still require proper authorization, scope controls, privacy handling, and respect for provider terms. Argus should never infer permission from a domain being publicly resolvable.

---

## Document Navigation

This is a long-form Markdown reference. Use your editor’s heading outline, or jump to a numbered section:

- **Fundamentals:** sections 1–4 — DNS concepts, resolution, records, transports, DNSSEC.
- **Capabilities:** sections 5–8 — DNS recon, passive DNS, historical intelligence, security, algorithms.
- **Engineering design:** sections 9–15 — tools, languages, architecture, schema, APIs, safety, dashboards.
- **Execution plan:** sections 16–19 — tests, roadmap, decisions, worked scenarios.
- **Reference:** sections 20–22 — common mistakes, glossary, verified primary-source bibliography.

---

## Executive Summary

**DNS Intelligence** transforms raw Domain Name System information into time-aware, source-attributed, actionable knowledge about infrastructure, ownership clues, security posture, changes, and possible threats. It goes considerably beyond resolving a name to an IP address.

A serious implementation answers:

1. **What exists?** Domains, subdomains, authoritative name servers, resource records, mail infrastructure, reverse DNS names, delegated zones, and related IPs.
2. **How is it connected?** Name → CNAME → service endpoint, name → A/AAAA → IP → ASN/provider; MX/NS/CAA relationships; certificate-to-hostname associations.
3. **What changed and when?** Historical observations, first/last seen times, removed or added records, resolution drift, TTL fluctuations, and newly exposed names.
4. **What is potentially risky?** Dangling DNS pointers, DNSSEC problems, mail-domain policy weaknesses, inconsistent delegation, suspicious DNS traffic, and threat-intelligence matches.
5. **How certain are we?** Exact observation source, timestamp, resolver vantage point, DNS response, confidence, limitations, and verification state.
6. **What should an analyst do?** Triage and prioritize changes and findings, review evidence, and export reproducible reports.

**Recommended first implementation:** a *modular monolith* with **Python + FastAPI**, **dnspython**, **PostgreSQL**, and a **TypeScript/React frontend**; isolated background workers when jobs outgrow request lifetimes. Integrate rather than reimplement mature discovery utilities where justified. Choose Go for an independent high-throughput DNS worker only after measured bottlenecks. PostgreSQL should initially store structured observations and relationships; avoid assuming a graph database, Elasticsearch, Kafka, or Kubernetes are needed. This is a design hypothesis to validate with prototypes, not a predetermined requirement. [S36–S43, S55]

### What Argus should and should not promise

| Promise Argus can support | Important limitation |
|---|---|
| Resolve DNS records from specified vantage points | A DNS result is a time- and resolver-specific observation, not permanent ground truth. |
| Discover candidate hostnames from passive sources | No passive source guarantees complete subdomain coverage. |
| Validate discovered candidates | A successful DNS response may be a wildcard, CDN, sinkhole, or unrelated shared service. |
| Reveal historical name/IP relationships | Historical passive DNS depends on sensor visibility and provider retention. |
| Highlight security-relevant anomalies | A heuristic signal is not proof of compromise or exploitation. |
| Identify DNS misconfiguration candidates | Many findings require environment-specific validation. |
| Detect selected DNS changes | An absent observation is not evidence that a name ceased to exist. |
| Correlate threat intelligence | Shared IPs, ASNs, or name servers are weak attribution evidence by themselves. |

### Suggested release priorities

| Stage | Main capability | Value |
|---|---|---|
| **P0** | DNS lookups, robust response handling, evidence storage, scope enforcement | Reliable foundations |
| **P1** | Passive discovery, candidate validation, wildcard handling, asset relationships | Useful recon workflow |
| **P2** | DNS change history, scheduled monitoring, DNSSEC/delegation/mail hygiene | Differentiation and analyst value |
| **P3** | Passive DNS vendors, RDAP, certificates, IOC correlations, risk scoring | Intelligence workbench |
| **P4** | Enterprise DNS telemetry, DGA/tunneling analytics, multi-tenant scale | Advanced detection; only if telemetry exists |

---

## 1. What DNS Intelligence Means

### 1.1 DNS versus DNS Intelligence

- **DNS:** the distributed, delegated namespace, resource-record database, and query-response protocol that helps applications locate services and publish metadata. [S01–S03]
- **DNS resolution:** the act of querying name/record data (or receiving cached answers).
- **DNS reconnaissance:** finding and validating candidate names, infrastructure, delegations, and DNS configuration, using passive research and scoped direct lookups.
- **Passive DNS (pDNS):** historical records assembled from observed DNS traffic and other collections. It is *not* equivalent to querying a public resolver once. [S29–S32]
- **DNS security posture assessment:** interpreting DNS, delegation, DNSSEC, certificate authorization, mail-policy, and service-pointer configurations.
- **DNS threat intelligence:** connecting DNS observations with suspicious indicators, infrastructure clustering, behavior, temporal changes, and external intelligence.
- **DNS telemetry / monitoring:** observing real DNS requests and responses at a permitted network sensor or DNS provider. Unlike public DNS research, this can identify *which internal client requested which domain* if collected in the right place. [S44, S56]

In Argus these should be related but independently testable subsystems. A lookup service, a collection adapter, a historical database, and a detection engine do **different work**.

### 1.2 Main audiences and use cases

| User | Question | Argus output |
|---|---|---|
| Penetration tester with permission | What hostnames and services appear associated with my target? | Validated asset inventory with source evidence |
| Attack-surface analyst | What changed in public DNS since the last snapshot? | Change timeline and prioritized findings |
| SOC analyst | Was a suspicious domain queried internally? | Only if approved DNS logs or telemetry are ingested |
| Threat researcher | Which domains historically resolved to this IP? | Provider-attributed historical pDNS edges |
| DNS administrator | Are delegation, DNSSEC, and mail policies healthy? | Configuration checks with reasoning |
| Incident responder | When was the suspect domain first observed? | Source-specific first-seen and last-seen values |
| Security engineer | Why did two resolvers disagree? | Per-resolver DNS responses, policy and vantage-point context |

### 1.3 Capability boundaries

DNS does **not** inherently tell you which physical server runs a website, which organization owns every shared IP, whether an application is vulnerable, whether a certificate is currently trusted, or whether a domain is malicious. These conclusions need other evidence and careful qualification. A record pointing to a CDN edge is not proof that the domain owner controls the edge IP. A listed hostname in certificate transparency is not proof it still exists or resolves.

---

## 2. DNS Fundamentals: The Underlying Technology

### 2.1 Namespace, delegation and zones

The global DNS is a hierarchy. A fully qualified domain name (FQDN) consists of labels separated by dots, ending conceptually at the root (`.`):

```text
.                                root
└── com.                         top-level domain (TLD)
    └── example.com.             domain / potentially a zone apex
        ├── www.example.com.     hostname / owner name
        ├── mail.example.com.
        └── dev.example.com.
```

- **Domain:** a subtree of the DNS namespace.
- **Zone:** the portion of the namespace administered by a particular authoritative DNS configuration; a domain may contain separately delegated subzones.
- **Zone apex:** the top of a DNS zone, normally containing SOA and NS records.
- **Delegation:** NS records in a parent zone refer queries for a child zone to its authoritative name servers.
- **Glue:** address records provided by a parent when necessary to locate an in-bailiwick delegated name server; glue is not itself an independent ownership claim.
- **Registrable domain (eTLD+1):** for many web/security workflows, derive with the Public Suffix List rather than simply taking the last two labels (`example.co.uk` shows why).
- **Subdomain:** a name below another name; it does not necessarily have an address record, represent an independently hosted service, or sit within the same zone.
- **FQDN normalization:** DNS comparisons are ordinarily case-insensitive for standard domain labels, but original spelling and internationalized display forms may matter for reporting.

The classic DNS specification is RFC 1034/1035; use the updated terminology in RFC 9499. [S01–S03]

### 2.2 Roles in a DNS lookup

| Role | What it does | Example |
|---|---|---|
| Application | Requests a service name/address | Browser, command-line tool, Argus worker |
| Stub resolver | Sends queries on behalf of a local application | OS resolver library |
| Recursive resolver | Finds answers, follows delegations and caches results | Unbound, public recursive resolver |
| Root server | Refers queries toward appropriate TLD infrastructure | Root DNS servers |
| TLD authoritative server | Supplies delegation information below the TLD | `.com` infrastructure |
| Authoritative server | Serves records for its configured zone | A domain's NS provider |
| DNS cache | Reuses valid answers until expiry or local policy | Recursive resolver or application cache |

**Recursive** refers to the resolver fulfilling the overall lookup for a client. **Iterative** refers to the successive queries/referrals that such a resolver typically performs upstream. A recursive resolver may be shared, local, or dedicated. [S01–S03, S55]

### 2.3 Full resolution walkthrough

Assume a client requests the A record for `www.example.com.` and the recursive cache is empty.

```text
Argus DNS Worker
    |
    | (1) Query www.example.com A
    v
Recursive Resolver
    |  (2) ask root where .com is served
    v
Root server --- referral to .com NS
    |
    |  (3) ask .com where example.com is served
    v
.com authoritative --- referral to example.com NS
    |
    |  (4) ask example.com authoritative for www.example.com A
    v
example.com authoritative --- answer / CNAME / negative answer
    |
    |  (5) cache according to TTL and resolver policy
    v
Recursive Resolver --- returns answer to Argus
    |
    v
Argus records response, source/vantage, timing and evidence
```

Important refinements:

1. Cached delegations or answers can skip upstream steps.
2. A CNAME may require further resolution; chase chains with loop/depth detection.
3. A DNSSEC-validating resolver may need DNSKEY/DS/RRSIG material and may return failure when validation fails.
4. Negative responses are cached too; repeated NXDOMAIN does not necessarily generate new authoritative traffic.
5. Authoritative answers can vary by geographic location, client subnet, split-horizon configuration, load-balancing, and time.
6. QNAME minimization reduces unnecessary leakage of full queried names to upstream servers. [S04, S05, S14]

### 2.4 DNS message format

The classic DNS message contains a **header**, **question section**, **answer section**, **authority section**, and **additional section**. This is an abstraction over the wire layout; individual sections can be empty. [S02]

```text
+----------------------------+
| Header (ID, flags, counts) |
+----------------------------+
| Question: QNAME/QTYPE/CLASS|
+----------------------------+
| Answer: resource records   |
+----------------------------+
| Authority: NS/SOA/etc.     |
+----------------------------+
| Additional: glue/OPT/etc.  |
+----------------------------+
```

Essential fields for an intelligence collector:

| Field | Interpretation | Why retain it? |
|---|---|---|
| QNAME | Requested domain name | Exact query target |
| QTYPE | Requested record type | Separates A, AAAA, TXT, etc. |
| QCLASS | Typically IN (Internet) | Avoid assumptions about unusual classes |
| QR | Query or response | Parsing correctness |
| RCODE | Response status | Distinguish success, absence, failure, refusal |
| AA | Authoritative answer flag | Context for data origin |
| RD / RA | Recursion desired / available | Resolver behavior |
| TC | Truncated response | Trigger TCP retry when appropriate |
| AD / CD | Authenticated data / checking disabled | DNSSEC interpretation |
| EDNS OPT | Extensions and advertised receive size | Support DNSSEC and error details |
| Answer RRsets | Returned records | Actual data |
| Authority section | Referral, SOA, negative proof, etc. | Investigate delegation and negative responses |
| Additional section | Helpful related data / OPT | Context; do not trust indiscriminately |
| TTL | Cache lifetime associated with records | Track freshness, not long-term stability |
| Transport and latency | UDP/TCP/DoT/DoH etc. | Troubleshooting and benchmarking |

Do **not** treat every additional-section address as an authenticated asset. Record bailiwick and answer provenance matter.

### 2.5 Response status distinctions

| Outcome | Meaning | Argus handling |
|---|---|---|
| `NOERROR` with answer | Query answered successfully | Parse RRsets and save observation |
| `NOERROR` without requested RRset (**NODATA**) | Name may exist but not have that record type | Save absence *for that type*, not nonexistent-domain conclusion |
| `NXDOMAIN` | Requested name does not exist in the responding DNS view | Save negative observation with time and resolver |
| `SERVFAIL` | Server could not complete processing; includes various failure causes | Retry carefully, inspect EDE, check DNSSEC issues |
| `REFUSED` | Server declines request | Preserve access/policy context; do not treat as nonexistent |
| `FORMERR` | Malformed or unsupported query format | Inspect protocol/EDNS behavior |
| Timeout / network error | No response obtained | Record as transport failure, **not** negative DNS proof |

Negative caching is specified in RFC 2308; caching of some resolution failures is strengthened in RFC 9520. Extended DNS Errors (EDE) can explain reasons behind failures and must not be confused with changing the DNS RCODE itself. [S04–S05, S08]

### 2.6 TTL, caching, freshness, and false conclusions

A DNS TTL describes how long RR data may remain in a cache under DNS caching rules. It is **not** the time the record was created, is not proof that it changed at expiry, and is not a guaranteed polling interval. An answer obtained from a caching resolver generally shows remaining TTL, not necessarily the authoritative configured TTL. [S03–S05]

For Argus, track separately:

- `observed_at`: when this particular lookup or source observation occurred.
- `answer_ttl_seconds`: the TTL actually returned by the answering vantage point.
- `first_seen_at` / `last_seen_at`: *within the scope of a particular collector or intelligence provider*.
- `source_first_seen` / `source_last_seen`: provider-supplied history, if available.
- `collected_at`: when Argus ingested external historical data.
- `expires_at` / `refresh_after`: Argus collection-cache decisions, distinct from historical storage.

When a record appears or disappears, confirm from a suitable resolver or authoritative source, allow for negative caching and propagation, and preserve contradictory observations.

---

## 3. Important DNS Record Types

Record types and numeric codes should ultimately be driven by the IANA DNS Parameters registry. The table below prioritizes records valuable to a security intelligence workbench. [S49]

| Type | Main purpose | Intelligence use | Common misinterpretation |
|---|---|---|---|
| **A** | Maps name to IPv4 | Asset ↔ IP associations, changes, provider mapping | One IP equals one owner |
| **AAAA** | Maps name to IPv6 | IPv6 exposure, dual-stack discrepancies | No A means domain is offline |
| **CNAME** | Alias to canonical target | SaaS/CDN relationships, dangling pointers | Alias target is owned by domain holder |
| **NS** | Authoritative name servers | Delegation, nameserver changes | Every observed NS controls the full registrable domain |
| **SOA** | Zone authority and timing metadata | Zone identity, serial tracking, negative caching context | SOA serial is a universally reliable timestamp |
| **MX** | Mail exchanger targets | Mail infrastructure discovery | MX alone proves an active mailbox |
| **TXT** | General text | SPF/DMARC/DKIM verification, domain proof, metadata | All long TXT entries are malicious |
| **PTR** | Reverse address-to-name | Hosting clues, incident pivots | Reverse name proves forward association or ownership |
| **CAA** | Controls which CAs may issue certificates | Certificate issuance policy | No CAA automatically means exploitable domain |
| **SRV** | Service target, port, priority, weight | Discover supported services | Service record proves an externally reachable service |
| **TLSA** | DANE certificate/key association | Signed-zone TLS policy | TLSA can be trusted without DNSSEC validation |
| **DS** | Parent-delegated DNSSEC key digest | Chain of trust assessment | DS existing guarantees working DNSSEC |
| **DNSKEY** | DNSSEC public keys | DNSSEC key/state analysis | Key record alone is validated proof |
| **RRSIG** | Signature over an RRset | Signature validity/expiry | Presence means validation passed |
| **NSEC / NSEC3** | Authenticated denial | Existence proofs, some enumeration considerations | NSEC3 makes enumeration absolutely impossible |
| **SVCB** | Service binding metadata | Service endpoints and transport parameters | Target always equals a browser-accessible host |
| **HTTPS** | SVCB variant for HTTPS origins | HTTP endpoint discovery, ALPN/hints | It is simply a replacement for A records |
| **DNAME** | Subtree-alias semantics | Complex alias/delegation interpretation | Exactly equivalent to CNAME |
| **SSHFP** | SSH key fingerprints | SSH host-key checking where securely validated | Equivalent to a host identity without verification |
| **NAPTR** | Rewrite/discovery rules | SIP/telephony and other service discovery | A browser endpoint |
| **LOC** | Location data | Occasional metadata | Exact current physical location |

**Modern record caveat:** HTTPS/SVCB records require careful parsing of alias versus service modes and parameters such as `alpn`, `port`, `ipv4hint`, `ipv6hint`, and ECH-related fields. Address hints are not interchangeable with verified A/AAAA results. [S18]

### 3.1 Mail authentication record interpretation

- **SPF** is published as a TXT record describing permitted senders at specified scopes. Parsing `include`, `redirect`, mechanisms, DNS-lookup limits, and policy endings matters. [S20]
- **DKIM** commonly publishes public keys under `selector._domainkey.example.com` TXT names; key presence does not prove messages are properly signed. [S21]
- **DMARC** publishes policy at `_dmarc.example.com` (with rules for organizational-domain discovery). Policy must be interpreted with SPF/DKIM alignment and report handling. `p=none` is not equivalent to a successful spoofing exploit. [S22]
- **MTA-STS / TLS-RPT** are related mail-security DNS policies and can be added to a later hygiene module, but require checking more than their TXT records to validate operational behavior.
- **CAA** restricts authorized certificate issuers; it is not a certificate inventory and does not itself prove a certificate was misissued. [S19]

### 3.2 DNSSEC records and validation

DNSSEC provides **origin authentication, integrity, and authenticated denial of existence**. DNSSEC does not encrypt query contents, protect endpoint devices, make malicious sites safe, or independently guarantee complete domain ownership knowledge. [S09–S13]

Typical trust chain:

```text
Trusted root DNSKEY
     |
     v
Validated DS in parent zone
     |
     v
Matching child DNSKEY
     |
     v
Verified RRSIG over an RRset
     |
     v
Authenticated answer or authenticated denial
```

An Argus DNSSEC inspector should report `secure`, `insecure` (unsigned/delegation without chain), `bogus` (validation failure), and `indeterminate`/`error` when appropriate. Prefer an established validating resolver or DNSSEC library over building a custom cryptographic validator. The AD bit is useful contextual evidence from a trusted validating resolver but is not a substitute for independently assured validation.

---

## 4. DNS Transports, Extensions, and Resolver Semantics

| Mechanism | Common port/protocol | Purpose | Argus implication |
|---|---|---|---|
| Classic DNS over UDP | UDP/53 | Common low-overhead DNS queries | Handle truncation, timeouts, abuse limits |
| DNS over TCP | TCP/53 | Full-sized answers, some specialized exchanges | Support TCP fallback and connection limits |
| EDNS(0) | DNS OPT pseudo-record | Larger negotiated responses and options | Parse OPT, extended RCODEs, DO, EDE |
| DNSSEC | DNS extensions/signatures | Authenticity and integrity | Validation state is separate from transport |
| DoT | TCP/853 | Encrypted client–resolver communication | TLS verification and privacy configuration |
| DoH | HTTPS, commonly 443 | DNS messages via HTTPS | HTTP, TLS, proxy, redirect and response handling |
| DoQ | QUIC, commonly 853 | Encrypted DNS transport using QUIC | Optional advanced resolver adapter |
| EDNS Client Subnet (ECS) | EDNS option | Provides partial client-network hints for geo responses | May change answers and has privacy effects |
| QNAME minimization | Resolver behavior | Minimizes leaked labels upstream | Changes authoritative visibility, not client result semantics |
| Extended DNS Errors | EDNS option | Adds failure context | Preserve EDE codes/text separately from RCODE |

Relevant standards: [S06–S08, S14–S17, S50].

### 4.1 DNSSEC versus encryption

**DoH/DoT/DoQ** protect the link between participating endpoints (subject to their transport security and authentication). **DNSSEC** validates DNS data origin/integrity through signing and trust. They solve different problems and can be deployed together. An encrypted connection to a resolver does not prove the zone data is correctly signed; DNSSEC does not hide queries from a network observer by itself. [S09, S15–S17]

### 4.2 Why Google DNS, Cloudflare DNS, and Quad9 differ

| Resolver | Address example | Key considerations |
|---|---|---|
| Google Public DNS | `8.8.8.8`, `8.8.4.4` | Large public recursive resolver; supports DNSSEC and DoH; policies and caching affect results |
| Cloudflare 1.1.1.1 | `1.1.1.1`, `1.0.0.1` | Public recursive resolver with DoH interface; endpoint responses reflect its vantage and implementation |
| Quad9 secure service | `9.9.9.9` | Includes malicious-domain blocking; filtered results may differ from non-filtering resolver results |
| Local Unbound | Environment-specific | Controlled cache and validation policy; useful for repeatable testing |
| Target authoritative NS | Discovered per zone | Provides authoritative view of its zone; queries require guardrails |

These are **recursive resolvers, not historical passive DNS databases**. Comparing their answers can reveal policy, geographic, caching, DNSSEC, or filtering differences; disagreement alone is not an attack finding. Store resolver identity, transport, time, and if relevant vantage/geography. Check each provider's terms and privacy policy before embedding or sending sensitive domain queries. [S33–S35, S55]

### 4.3 Authoritative versus recursive result collection

**Recursive query:** easiest initial implementation; receives what that resolver currently believes or cached.  
**Direct authoritative query:** helps inspect delegation and authoritative content, but requires selecting the right zone/server, handling referrals and bailiwick carefully, and avoiding large-scale directed query floods.  
**Historical passive DNS query:** returns previous observations from a provider, not necessarily current truth.  
**Internal DNS-log collection:** tells you what clients queried in a permitted network, not simply what exists on the public internet.

Argus must label these result classes explicitly; merging them without provenance undermines the intelligence value.


---

## 5. Functional Capability Catalogue — What DNS Intelligence Can Do

The following describes functional requirements, not features claimed to exist in Argus today. Each module must have its own tests and evidence model.

### 5.1 DNS record lookup and inspection

**Goal:** For a scoped FQDN, obtain a reproducible view of requested DNS RR types.

**Inputs:** target name, record types, selected resolver(s), transport, requested DNSSEC behavior, timeout/retry budget, project identifier, authorization context.  
**Operation:** validate → normalize → issue type-specific queries → handle CNAME/referrals/negative statuses → parse answers → store raw/normalized evidence → expose results.  
**Outputs:** typed RRsets, statuses, TTLs, timestamps, resolver metadata, errors, raw-message reference.  
**Dependencies:** dnspython or another capable DNS client; configured resolver access.  
**Quality criteria:** accurate record parsing, correct NXDOMAIN/NODATA semantics, IPv6 support, no infinite CNAME loops.

**Suggested features:** multiple record-type selection; raw and structured views; DNSSEC status; TCP fallback; query trace; comparison over time; export JSON/CSV.

### 5.2 Domain and subdomain discovery

**Goal:** Find candidate FQDNs within an approved scope and verify what can currently be resolved.

**Discovery mechanisms:**

1. **Certificate Transparency (CT):** extract names from certificate Subject Alternative Names in searchable certificate data. CT describes publicly logged certificate issuance, not a canonical list of all hosts. Wildcard entries (`*.example.com`) indicate a certificate pattern, not every concrete subdomain. [S26]
2. **Passive search and OSINT:** collect names from search indexes, passive provider APIs, public datasets, developer references, public documentation, and provider-authorized sources. Source licenses and query restrictions vary. [S36–S37]
3. **Passive DNS historical records:** request prior subdomains or record associations from a licensed source. [S29–S32]
4. **DNS record pivots:** consider MX, NS, CNAME, SRV, PTR, and zone delegation data as leads; validate scope and ownership separately.
5. **Wordlist-based candidate generation (active DNS):** combine approved root with common labels and query candidates at a controlled rate. This is explicitly not the same as passive discovery.
6. **Controlled permutations:** derive names from known patterns (e.g., `dev-`, `stage-`, region aliases). Avoid combinatorial explosion.
7. **Zone data (only when authorized):** administratively exported DNS zone inventory or permitted AXFR/IXFR. [S23–S24]
8. **Linked external inventory:** ingest cloud/DNS provider exports, CMDB entries, or internal asset registry when the operator is authorized.

**Crucial distinction:** `discovered` ≠ `resolves now` ≠ `hosts a reachable service` ≠ `owned asset`.

**Recommended processing pipeline:**

```text
Approved root + scope
      |
      v
Discovery adapters (CT / passive API / inventory / optional candidates)
      |
      v
Canonicalize names + PSL checks + IDNA processing
      |
      v
Deduplicate candidates; retain every supporting source
      |
      v
Authorized DNS validation (A / AAAA / CNAME / selected types)
      |
      +--> wildcard likelihood check
      +--> DNS response / failure classification
      +--> out-of-scope relationship guard
      |
      v
Asset entities + immutable observations + confidence
      |
      v
Dashboard / export / scheduled recheck
```

**Outputs:** unique names, proof of discovery, current resolution status, DNS relationships, wildcard label, last validated, ownership/scope classification.

### 5.3 Wildcard DNS detection

Wildcard records can make fabricated hostnames resolve, creating enormous numbers of false positives in enumeration. DNS wildcard processing follows nuanced matching rules (including closest-encloser behavior), so one random probe under the apex does not establish a complete wildcard model for all descendants. [S25, S39]

**Practical detection approach:**

1. For an approved zone/subzone, generate several high-entropy nonexistent labels at the appropriate depth.
2. Query the same RR types and vantage point used for candidate validation.
3. Compare response shapes, CNAME chains, canonicalized RRsets, address/provider patterns, and response stability.
4. Repeat across likely delegation or wildcard boundaries and, if needed, a later time.
5. Label a candidate `wildcard_like` when its response is indistinguishable from the controls, but do **not** automatically delete it.
6. If HTTPS/application evidence is available, a real named service might still be distinguishable by host routing, certificate, content, or an inventory source.

**False positives:** content-distribution systems, catch-all web hosts, geo-routing, rotating addresses. **False negatives:** wildcard responses with dynamic record sets, delegation boundaries, and name-specific routing. Use `definite`, `probable`, or `unknown` inference labels only as justified by evidence.

### 5.4 DNS zone and delegation intelligence

**Goal:** Understand which authorities serve which names and identify misconfigurations.

**Functions:** discover parent and child NS sets; inspect SOA; compare parent delegation to child-published NS; detect missing glue when required; identify inconsistent or unreachable authoritative servers; observe response mismatches; show DNSSEC DS/DNSKEY chain; detect unexpected changes in provider or name servers.

**Inputs:** zone apex, authority server list, reference resolver, allowed query types.  
**Outputs:** delegation graph, consistency checks, failure evidence.  
**Important caveat:** lame delegations, glue anomalies, or inconsistencies need careful reproduction from multiple vantage points. `dig +trace` is a useful diagnostic, not proof that an entire zone is broken.

**AXFR/IXFR:** AXFR transfers a zone; IXFR transmits changes. They are standard mechanisms for authoritative infrastructure. Do not offer unrestricted zone-transfer testing by default; require explicit authorized scope and rate limits. A failed transfer often simply indicates correct access control, while a successful transfer is not universally a vulnerability (some zones intentionally publish). [S23–S24]

### 5.5 Reverse DNS and infrastructure association

**Goal:** Connect IP addresses with published reverse names and possible hosting context.

- PTR lookups use `in-addr.arpa` for IPv4 and `ip6.arpa` for IPv6.
- Forward-confirmed reverse DNS (FCrDNS) compares PTR results and forward resolution, often useful in mail or inventory investigations.
- RDAP can provide registration details about domains and IP blocks; BGP/RIR datasets can associate addresses with origin ASNs and providers.
- ASN/provider, geolocation and shared-IP relationships should be **separate inferred attributes**, not ownership verdicts.
- One cloud/CDN IP may be associated with unrelated customers. One PTR may be missing or misleading; neither PTR nor IP ASN association proves a domain owner's control.

**Output:** relationship graph with edge type, source, observed time, confidence, and known hosting/CDN indicators. [S27–S28, S30]

### 5.6 Passive DNS history and infrastructure pivots

**Goal:** Analyze historically observed resource-record associations.

Typical analyst questions:

- Which IPs has `example.com` resolved to in this provider's dataset?
- Which observed hostnames have shared the selected IP?
- When was a CNAME relationship first or last recorded?
- Which names previously used a suspicious name server?
- Did suspicious names appear together in time or rotate through the same infrastructure?

**Architecture:** implement provider adapters with per-provider credentials, rate limits, pagination, mapping logic, license flags, and provenance. The normalized schema should accommodate `rrname`, `rrtype`, `rdata`, `time_first`, `time_last`, count, and source-specific metadata where available. Keep provider-generated first/last-seen dates distinct from Argus observation dates. The Passive DNS Common Output Format exists as an IETF *draft*; it is not an RFC or a guarantee that every vendor uses precisely the same semantics. [S30–S32, S51]

**Critical limitations:** sensor and provider coverage is uneven; datasets may differ in geography, collection method, filtering, retention, false positives, and timestamp interpretation. 'First seen' means first seen **by that source**, not first created on the internet.

### 5.7 Certificate Transparency and TLS relationships

CT collects publicly submitted certificate information in append-only logs, providing useful names and issuance evidence. [S26]

**Pipeline:** certificate source → parse SAN/CN carefully → normalize DNS names → scope candidate names → connect certificate identity and validity times → separately resolve the names → preserve certificate and source references.

**Uses:** discovering overlooked names, investigating unexpected issuers, identifying certificate reuse across hosts, and detecting issuance changes when feed access supports monitoring.

**Caveats:** certificate logs do not prove that a DNS name currently exists; wildcard certificates do not enumerate every covered host; private PKI is generally not visible in public CT; a hostname appearing on a public certificate does not necessarily mean it is in your authorized scan scope.

### 5.8 DNSSEC assessment

**Recommended checks:** DNSSEC signed/unsigned status, DS at parent, DNSKEY at child, signature validity and expiration, algorithm support, broken delegation chain, authoritative/validating resolver contradictions, NSEC/NSEC3 denial mechanisms, EDE on validation failure.

**Output:** assessment with validation state and direct diagnostic evidence, not simply a green 'DNSSEC=yes'. For comprehensive validation rely on an established validator such as Unbound or specialized diagnostic tooling such as DNSViz; avoid implementing cryptographic validation from scratch. [S09–S13, S55, S57]

**Advanced learning:** some NSEC configurations reveal ordered name relationships and historically enabled zone walking; NSEC3 hashes owner names and raises the difficulty of enumeration, but does not make all discovery or guessing impossible. Because of its sensitivity, any deliberate DNSSEC-based enumeration should require explicit permission and a bounded workload. [S13]

### 5.9 Email-domain hygiene

**Functions:** report SPF syntax/policy and excessive lookup risk, DKIM selector inventory if known, DMARC policy and alignment considerations, MX dependency chains, CAA posture, and optional MTA-STS/TLS-RPT posture. [S19–S22]

**Avoid misleading reports:**

- An absent SPF record is not sufficient to assert a specific domain can be spoofed in practice.
- `p=none` means a domain publishes a monitoring-oriented DMARC policy, not necessarily no authentication.
- A DKIM selector cannot be discovered exhaustively through standard DNS alone.
- Authentication policies may be intentionally configured for complex email workflows.
- SPF/DKIM/DMARC findings require domain-specific context and appropriate severity.

### 5.10 Dangling DNS and potential subdomain takeover

A dangling DNS record may point toward a removed or unclaimed external service. Some cloud/SaaS services permit another party to claim the target resource; others protect against it. Microsoft documents this risk for cloud-hosted DNS pointers. [S47]

**Safe validation ladder:**

1. Discover a CNAME or another service mapping under an authorized organization.
2. Identify provider-specific target patterns and whether the underlying resource currently exists using noninvasive evidence.
3. Check provider guidance for safe validation and claim protections.
4. Mark a **candidate**, not an exploitable finding, until conditions are proven without unauthorized account/resource claims.
5. Offer remediation such as deleting obsolete records or verifying external-service ownership.

**Do not automatically create or claim third-party resources**, capture user traffic, or infer universal exploitability from a CNAME whose target does not resolve.

### 5.11 DNS change detection and continuous monitoring

**Changes to watch:** new/removed A and AAAA; changed IP or ASN; new CNAME targets; NS provider changes; SOA/DS/DNSKEY changes; MX modifications; SPF/DMARC/CAA policy changes; unexpected high-risk records; persistent resolution failures; renewed CT candidates; provider or resolver disagreements.

**Implementation:** collect timed snapshots; canonicalize each RRset independent of record order; compare only equivalent observation contexts; create `change_events` with old/new values, confirmation status, and provenance; suppress repeated identical notifications; allow analyst acknowledgement.

**Examples of severities:**

- MX changed to unfamiliar infrastructure: investigate; not necessarily malicious.
- CNAME changed to a deprovisioned service: candidate dangling pointer.
- Unexpected NS/DS change: potentially higher priority, especially on business-critical domains.
- A record changed within a known CDN: often expected.

**Caveat:** TTL expiration by itself is not a change event. Sudden query failure may be resolver failure rather than deletion.

### 5.12 Threat-intelligence enrichment and correlation

**Goal:** Turn names and IPs into evidence-backed investigation leads.

**Enrichment dimensions:** indicator reputation from vetted feeds; registration metadata; historic resolutions; ASN/network; certificate identities; domain age where available; DNS behavior; shared infrastructure; malware/campaign reports with dates; prior internal alerts.

**Correlation rules:**

- Stronger signals: high-quality direct IOC match relevant to the observation time, repeated shared unique infrastructure with independent corroboration, explicit known-malicious behavior, analyst-validated indicators.
- Weaker signals: shared CDN IP, common public name server, a single low TTL, high lexical entropy alone, recent domain registration alone.
- Include source reliability, staleness, false-positive context, and linkage rationale.

**Never claim attribution** solely because two domains share an IP, registrar, ASN, certificate issuer, or generic infrastructure.

### 5.13 Multi-resolver comparison and anomaly analysis

Query the same name/QTYPE from a bounded set of configured vantage points, preserving resolver identity and time.

**Compare:** RCODE, RRset values, TTL distributions, AD/validation state, EDE, latency, and transport failures.

**Potential explanations for disagreement:** stale cache, geo DNS, ECS, DNS64, split-horizon DNS, provider security filtering, DNSSEC failures, load balancing, resolver policy, transient changes, or network-level interception. Treat differences as investigative signals rather than automatic malicious findings. [S33–S35, S50]

### 5.14 Reporting and investigation workbench

The platform should generate:

- Domain dossier: current records, relationships, hosting clues, security posture, related names, change history.
- Evidence bundle: observation time, source, query, resolver/vantage, RCODE, normalized answers, tool/library versions and non-sensitive raw details.
- Threat indicator dossier: reputations with sources and freshness, historical DNS, related certificates, corroborating evidence.
- Change report: what changed, baseline, comparison method, severity rationale, confirmation status.
- Export: JSON, CSV, Markdown, and later STIX-compatible representations where appropriate.

A complete report should explicitly distinguish **fact**, **inference**, **hypothesis**, and **unknown**.

---

## 6. Collection Modes: Passive, Active, Historical, and Telemetry

These modes must be named precisely because the consequences differ significantly.

| Mode | Examples | Does Argus contact target-controlled infrastructure? | Typical data |
|---|---|---|---|
| Passive third-party OSINT | CT search, public metadata sources | Often no direct contact to target, but requests go to providers | Candidate hostnames, certificates, citations |
| Passive DNS API | Licensed pDNS provider | Query goes to provider, not normally the target's DNS servers | Historical RR associations |
| Standard DNS verification | Ask recursive resolver for known name | Resolver may contact authoritative target infrastructure on cache miss | Current response |
| Active DNS enumeration | Generate and resolve many candidate names | Potentially yes, through resolver/authoritative infrastructure | Discovered or wildcard names |
| Authoritative diagnostics | Query target nameservers directly | Yes | Delegation, SOA, authority status |
| Zone transfers | AXFR/IXFR | Yes | Zone data when explicitly authorized |
| Network DNS telemetry | Collect DNS logs inside a permitted network | Sensor sees approved network activity | Client query behavior and responses |
| Cloud DNS provider logs | Approved API/export | Via provider API | Configurable per-provider request/response/zone logs |

**Operational caution:** Even so-called passive discovery can involve API queries with account or privacy consequences. Using a recursive resolver to test names does generate DNS requests and may reach authoritative servers. A classification as 'passive' should not be used to bypass authorization policy.

### 6.1 Data-source matrix

| Data source | Most suitable purpose | Access/limitations |
|---|---|---|
| Live recursive DNS | Current lookups | Free/public offerings exist; cache, filtering, geography, fair-use constraints |
| Authoritative DNS | Delegation/zone truth for given vantage | Scoped requests; no discovery of every hidden name |
| CT logs / CT search services | Certificate-associated names | Not complete DNS inventory; service rate/API terms vary |
| DomainTools DNSDB | Historical pDNS / pivots | Commercial/access conditions; provider-specific time semantics |
| CIRCL Passive DNS | Historical DNS for trusted researchers | Access restricted to trusted partners; not a general free endpoint |
| Spamhaus pDNS | Historical DNS pivots | Credentialed product/API and quota terms |
| Commercial DNS/attack-surface APIs | Enrichment and discovery | Licensing, pricing, correctness vary |
| Domain/IP RDAP | Registration metadata | Access/redaction/registry differences; not DNS record history |
| Cloud provider DNS logs | Operated zones and request behavior | Only if the organization has appropriate access |
| Zeek DNS logs | Network behavioral detection | Requires approved sensor visibility; encrypted DNS limits content visibility |
| Existing asset inventory | Ownership and scope confirmation | Internal access; often most authoritative for ownership |
| Internal resolver logs | Query behavior / client activity | Highly sensitive; retention/access control required |

**RDAP note:** ICANN transitioned gTLD registration data services to RDAP as the definitive source from 28 January 2025, with specified legacy exceptions. Build a modern RDAP adapter rather than treating public WHOIS scraping as the default. [S27–S28]

### 6.2 Vendor-interface abstraction

Define each connector with a normalized interface:

```text
ProviderCapability:
  current_lookup | historical_forward | historical_reverse |
  subdomain_discovery | registration_lookup | ct_search |
  resolver_comparison | internal_dns_events

ProviderResult:
  source_id, provider_request_id, collected_at,
  observation_start, observation_end,
  raw_payload_ref, normalized_records, license_context,
  pagination_state, error_class, coverage_notes
```

A pDNS provider might expose a `HOST` query for name→IPs, `IP` for IP→names, or `NS` for shared authority; that is vendor-specific and should be mapped into a shared internal representation rather than hard-coded into the UI. [S31–S32]

### 6.3 Source quality, confidence and provenance

For each observation store:

- Origin source, provider, dataset and collection method.
- Source record identifier if available.
- Collection and observation timestamps, with timezone normalized to UTC.
- Resolver/vantage, record type, response status, and query method.
- Exact original value (when policy permits) and normalized value.
- Whether the provider supplied counts or time ranges, and their definitions.
- Confidence level and the *reason* for that level; avoid arbitrary confidence presented as fact.
- Privacy, attribution, and redistribution restrictions.
- Refresh/expiry context, data freshness, and any parsing errors.

An evidence-aware system should be able to explain **why an edge or alert exists** and reconstruct the raw observations supporting it.

---

## 7. Threat Analysis Through DNS

Public DNS inventory and internal DNS behavior are complementary, but not interchangeable. Detections involving which process or endpoint requested a name require endpoint or network telemetry—not just a domain lookup. MITRE ATT&CK explicitly includes DNS-based command-and-control behavior. [S44, S45–S46, S48]

### 7.1 DNS tunneling / exfiltration indicators

Potential signals (not standalone verdicts): unusually long and high-entropy subdomains; many unique labels below the same parent; atypical QTYPE distributions; high query rates; repeatable periodic intervals; encoded-looking payloads in name labels; suspicious TXT traffic; endpoints contacting uncommon DNS destinations; correlation with suspicious processes. [S44, S48]

**Inputs needed:** actual client requests, timestamps, query labels, per-host baselines, resolver paths, and optionally EDR process data. **Output:** investigation alert with observed examples, time window, baseline comparison, and ATT&CK mapping (T1071.004). **False positives:** telemetry, anti-malware products, service discovery, CDNs, tracking IDs, modern application-generated subdomains, and legitimate testing.

### 7.2 DGA-like domain patterns

Domain Generation Algorithms can produce many generated candidate names used in malware rendezvous. Signals include bursts of NXDOMAIN, lexical statistics, uncommon registration patterns, repeated behavior by a single endpoint, and known DGA feed matches. [S45]

A sample character-distribution feature is Shannon entropy:

```text
H(label) = - sum_over_characters [ p(char) * log2(p(char)) ]
```

This measures character-distribution uncertainty; it does **not** prove maliciousness. Legitimate hashes, tracking identifiers, random deployment names, and CDNs can score highly. Combine with NXDOMAIN rate, domain age, client context, query sequences, and corroborating intelligence.

### 7.3 Fast-flux-like DNS changes

Rapidly changing A/AAAA mappings, short TTLs, and diverse ASNs may support a fast-flux hypothesis. But DNS-based global load balancing and CDNs naturally rotate addresses, sometimes rapidly. Use multiple time-stamped observations and provider context before alerting. MITRE describes fast flux under T1568.001. [S46]

### 7.4 Suspicious domain lifecycle

Potential lifecycle features include registration appearance; first CT appearance; first observed DNS resolution; new or changed NS/MX; sudden IP migration; later sinkhole/takedown observations; eventual nonresolution. These signals can inform investigation but cannot reconstruct an exact authoritative history unless you operate the zone or have appropriate reliable logs.

### 7.5 Reverse DNS and infrastructure clustering

**Graph pivots:** domain→IP, IP→historical cohosted names, domain→NS, names→certificate, IP→ASN, domain→registration. Enforce time windows and edge provenance.

**Graph pitfalls:** huge shared infrastructure hubs cause false clusters. Down-weight generic infrastructure edges (public DNS providers, shared mail providers, CDNs) and prefer rare, corroborated relationships. A visually close graph is not evidence of common ownership.

### 7.6 Example analytic rules and caveats

| Rule | Inputs | Basic logic | Main false-positive concern |
|---|---|---|---|
| Sudden high NXDOMAIN rate | Client DNS logs | Baseline counts by endpoint/window | Misconfigured software, typo-generating apps |
| Long unique subdomains | Client DNS logs | Novel labels, length, frequency | Legitimate encoded IDs, trackers |
| Suspicious DNS beacon | Client/process logs | Repeated periodic requests plus context | Health checks, polling |
| New critical-domain NS | Authoritative/recursive snapshots | Confirm change against last clean state | Planned migration |
| Unusual MX change | Domain snapshot history | New MX provider/ASN/target | Legitimate mail migration |
| Known malicious domain query | Trusted IOC feed + client log | Exact match with source/date context | Outdated/misclassified IOC |
| Fast-flux hypothesis | Historical high-frequency DNS data | IP turnover + short TTL + multiple ASNs | CDN / DNS-based traffic engineering |
| Potential dangling CNAME | Current DNS + provider-specific evidence | Reference to deprovisioned external service | Intentionally disabled service, nonclaimable provider |
| DNSSEC validation failure | Validating resolver and authority diagnostics | SERVFAIL/EDE + chain failure evidence | Resolver bug or temporary policy problem |

### 7.7 Decision logic: avoid a single opaque risk number

A credible approach is to show a separate **confidence** (strength of evidence) and **impact/severity** (possible consequence) for each finding. Optional aggregate scores should be transparent, tunable and clearly labelled *heuristics*.

```text
Finding = {
  rule_id,
  title,
  target_id,
  observed_at,
  evidence_refs: [...],
  inference: "potential dangling CNAME",
  confidence: "medium",
  impact: "context-dependent",
  reasons: [...],
  contradictory_evidence: [...],
  recommended_next_step: "verify with service owner",
  status: "needs_review"
}
```

Avoid scores such as '92% malicious' unless there is a validated, calibrated probabilistic model with documented performance and appropriate base rates.

---

## 8. Algorithms and Processing Logic

### 8.1 Domain canonicalization and identity

1. Strip surrounding whitespace; reject control characters and malformed input.
2. Parse valid domain names—not arbitrary URLs—at the DNS layer. If users supply URLs, extract and validate hostnames in a separate boundary layer.
3. Handle trailing root dot consistently; preserve original input separately.
4. Normalize case for standard DNS comparisons.
5. Convert valid internationalized names through IDNA processing with an explicit compatibility/security policy; preserve human-readable Unicode alongside canonical ASCII (A-label) where useful.
6. Validate DNS wire-length limits (individual labels up to 63 octets and full wire-format name up to 255 octets, including encoding overhead). Avoid assuming Unicode character counts equal octet counts.
7. Determine registrable domain using a maintained Public Suffix List implementation; handle private suffix rules and custom organization-controlled domains.
8. Never use naive suffix checks such as `candidate.endswith("example.com")` for authorization (it would include `notexample.com`). Compare properly parsed labels and exact configured scope rules.
9. Store canonical name and display name distinctly. Use explicit target-scope approval for delegated and out-of-scope links.

### 8.2 RRset canonicalization and comparisons

A DNS RRset is broadly a set of records for the same owner name, class, and type. Normalize elements for comparison without conflating distinct semantics:

```text
CanonicalRecordKey = (canonical_owner, rrclass, rrtype, canonical_rdata)
CanonicalRRsetKey  = (canonical_owner, rrclass, rrtype)
ObservationKey     = (canonical_record_key, source, vantage, observed_at)
```

- Ignore ordering within a set for change detection.
- Preserve exact raw RDATA because normalization rules differ by type (TXT binary chunks, MX preference, SVCB parameter ordering, IP canonical formatting, domain-target names).
- Track TTL separately because TTL variation does not necessarily mean the address data changed.
- Do not merge DNSSEC `secure`, `bogus`, or `indeterminate` states merely because RDATA matched.

### 8.3 Candidate deduplication

Store one canonical asset identity for a name in a given tenant/project namespace, but multiple **discoveries**, **observations**, and **source attributions**. Example: CT and pDNS both propose `api.example.com`; that should not create two FQDN entities, but each source should still appear as separate evidence.

### 8.4 Change detection

```text
for each (name, qtype, vantage, collection policy):
    previous = last_valid_comparable_snapshot(...)
    current  = validated_current_snapshot(...)
    if current.is_transport_failure:
        emit health event, not record deletion
    else if current.rrset != previous.rrset:
        create tentative change event
        verify according to criticality and stability policy
        emit confirmed/uncertain change with evidence
```

Use an interval appropriate to target criticality, provider quotas, signal noisiness, and configured TTL. Never attempt to turn all records into a permanently synchronized 'current truth' view.

### 8.5 Graph inference

Represent relationships as time-scoped evidence-carrying edges:

- `FQDN --resolves_to--> IP`
- `FQDN --aliases_to--> FQDN`
- `ZONE --delegated_to--> NAMESERVER`
- `FQDN --mail_exchanger--> FQDN`
- `CERTIFICATE --contains_name--> FQDN`
- `IP --announced_by--> ASN` (separate network data source)
- `DOMAIN --registered_via--> REGISTRAR` (separate RDAP source)

Each edge must include source, confidence, observed interval, and caveat. Inferred ownership is a **separate, human-reviewed assertion** rather than a direct property of a DNS edge.

### 8.6 Prioritization model

For an early Argus release, prefer explicit rules:

- Criticality: is the asset marked business-critical by an authorized owner?
- Exposure: does the finding involve publicly visible or private infrastructure?
- Novelty: is this a verified change from baseline?
- Corroboration: how many independent *high-quality* sources agree?
- Threat evidence: any high-confidence direct IOC or telemetry evidence?
- Configuration context: documented exception, planned change, allowlist?

Consider statistical learning only after you have a sufficiently labelled dataset and can evaluate false positives, calibration and drift. [S44–S48]


---

## 9. Existing Tools and What Argus Should Learn from Them

The goal is **not** to recreate every mature security tool. Review their designs, integrate suitable components, and preserve source attribution. Tool selection requires licensing, maintenance, safety, and current-version checks.

| Tool / library | Primary role | Language / form | Lessons for Argus | Cautions |
|---|---|---|---|---|
| `dig`, `delv` | DNS query and diagnostics | CLI tools | Inspect raw DNS, DNSSEC and resolver flags | Manual diagnostic baseline, not full intelligence platform |
| `nslookup` | Simple lookup | CLI | Useful beginner comparison | Less convenient for complex DNS diagnostics |
| **dnspython** | DNS query, parsing and async resolver APIs | Python library | Strong initial worker implementation | Must set timeouts/concurrency correctly; validate behavior per version |
| **miekg/dns** | DNS protocol library | Go package | Suitable for custom Go DNS tooling | More engineering work for a Python-first application |
| **OWASP Amass** | Attack-surface discovery and relationship modeling | Open-source framework | Open Asset Model, discovery sources, graph concepts | Do not assume all entities are owned/authorized |
| **subfinder** | Passive subdomain candidate collection | Go CLI | Provider modules, source attribution, workflow integration | Providers can need keys, quotas or license terms |
| **dnsx** | DNS query and validation toolkit | Go CLI/library | Record lookup, resolver support, wildcard processing | Integration and version contracts need tests |
| **puredns** | Resolution, wildcard handling, revalidation | CLI/tool | Multiple-stage validation and false-positive control | High-volume operation requires strong query-budget safeguards |
| **ZDNS** | High-throughput DNS measurement | Go CLI/library | Resolver pooling, caching, structured output, controlled parallelism | Overkill for small initial workloads |
| **Unbound** | Recursive, caching, validating DNS resolver | Network service/library | Independent DNSSEC validation, controlled recursive behavior | Operations and trust-anchor management |
| **DNSViz** | DNSSEC analysis and visualization | Diagnostic service/tool | Clear chain-of-trust presentation and root-cause evidence | Analysis may require external service or separate deployment |
| **Zeek** | Network traffic analysis | Sensor/log producer | Capturing DNS event fields and protocol-level telemetry | Encrypted DNS limits visibility; deployment requires permission |
| **CoreDNS** | Extensible DNS server/service discovery | Go server | Plugin architecture and instrumentation design | Not a replacement for pDNS history |
| **MISP passive DNS modules** | Enrichment integrations | Platform modules | Reuse threat intelligence connectors | Credential/access requirements differ by provider |

Primary documentation: [S36–S43, S55–S59, S31].

### 9.1 Build versus integrate versus defer

**Build in Argus:** canonical data model, user authorization, scope management, job orchestration, resolver comparison, evidence/provenance, event history, result normalization, security checks, analyst workflows, and reporting.

**Integrate selectively:** existing passive enumeration tools, pDNS vendors, RDAP clients, validating resolvers, CT sources, and telemetry ingestion from already-deployed sensors.

**Defer:** a custom full recursive DNS server, a global passive DNS sensor network, a bespoke DNSSEC validator, an internet-scale mass-resolution engine, high-fidelity ML-based attribution, and complex graph-distributed infrastructure.

### 9.2 Programming language evaluation

| Requirement | Python | Go | Rust | Initial decision |
|---|---|---|---|---|
| Standard DNS queries and RR parsing | Strong (`dnspython`) | Strong (`miekg/dns`) | Capable; evaluate libraries | Python |
| API development, schemas, integrations | Strong | Strong | Capable but more effort | Python/FastAPI |
| Many concurrent I/O lookups | Good with async/bounds | Very good with goroutines | Very good | Benchmark first |
| High-throughput standalone resolver | Good, with more tuning | Very attractive | Strong performance, greater complexity | Go only if needed |
| Threat intel data processing and experimentation | Very strong ecosystem | Strong general tools | More custom effort | Python |
| Developer learning/maintainability | High for small teams | High after Go familiarity | Steeper curve | Python initially |
| Frontend | Not the natural fit | Not the natural fit | Not the natural fit | TypeScript + React |

**Decision hypothesis:** One Python backend and worker stack reduces language fragmentation while you learn protocol internals. When a worker demonstrably needs high-throughput low-overhead DNS measurement, compare a Go worker under equivalent traffic, reliability, and resource budgets. A language benchmark performed without controlling network latency, caching, query distribution, and target/server limits is not meaningful.

---

## 10. Proposed Argus DNS Intelligence Architecture

### 10.1 Recommended architecture: modular monolith with worker processes

```text
                         ARGUS WEB FRONTEND
                    React + TypeScript (proposed)
                                 |
                         HTTPS / RBAC session
                                 |
                                 v
                        ARGUS API (FastAPI)
                                 |
            +--------------------+-------------------+
            |                    |                   |
       Project / Scope       DNS APIs          Evidence / Reports
       Authorization         Job Control        Search / History
            |                    |                   |
            +--------------------+-------------------+
                                 |
                        Job DB + optional queue
                                 |
                                 v
                       Background DNS Workers
            +--------------------+-------------------+
            |                    |                   |
       Live DNS Resolver   Passive Source      Analysis / Correlation
       (dnspython)         Adapters            Engine
            |                    |                   |
       UDP/TCP/DoH/DoT    CT / pDNS / RDAP    DNSSEC / changes /
       / Auth NS          / approved tools     hygiene / threat IOCs
            |                    |                   |
            +--------------------+-------------------+
                                 |
                 Normalize + Validate + Preserve Evidence
                                 |
                                 v
                           PostgreSQL
                 Projects / Scopes / Assets / RRsets
                 Observations / Jobs / Sources / Findings
                                 |
                   Optional protected raw artifact store
                                 |
                        Metrics / Logs / Traces
```

**Why this structure:** network lookups are I/O bound, often slower than normal API response lifetimes, and may need retries and quotas. Separate API request handling from long-running collection. A worker can still belong to the same modular monolith codebase. PostgreSQL offers transactions, relational data, indexing, and JSONB metadata without introducing many databases. Add a task queue (e.g. Redis-backed Celery) only when the durable job model and load justify it.

### 10.2 Module boundaries and suggested repository structure

```text
argus/
├── apps/
│   ├── api/                    # HTTP endpoints and validation
│   ├── worker/                 # Job entry points and orchestration
│   └── web/                    # DNS intelligence interface
├── packages/
│   ├── core/                   # IDs, auth context, configuration, errors
│   ├── dns_intelligence/
│   │   ├── domain/             # Canonical entities and invariants
│   │   ├── collection/
│   │   │   ├── resolver.py     # Resolver client abstraction
│   │   │   ├── authoritative.py
│   │   │   ├── ct_adapter.py
│   │   │   ├── pdns_adapter.py
│   │   │   └── rdap_adapter.py
│   │   ├── normalization/      # Domain, RR, IDNA, PSL logic
│   │   ├── analysis/           # Wildcards, diffs, hygiene, rules
│   │   ├── persistence/        # ORM, repository, migrations
│   │   ├── services/           # Application use cases
│   │   └── contracts/          # Validated DTOs and enums
│   ├── threat_intelligence/    # External IOC ingestion and matching
│   └── reporting/              # Reports and evidence exports
├── infra/
│   ├── compose/
│   ├── migrations/
│   ├── monitoring/
│   └── config/
├── tests/
│   ├── fixtures/               # Synthetic DNS responses, zone data
│   ├── unit/
│   ├── integration/
│   ├── contract/
│   └── performance/
├── research/
│   ├── dns-intelligence.md
│   └── decisions/
└── docs/
    ├── data-dictionary.md
    ├── api-contracts.md
    └── threat-model.md
```

This is a **proposed** structure. Do not reorganize a functioning codebase without auditing current module boundaries and tests first.

### 10.3 End-to-end workflows

#### Workflow A: single-domain investigation

```text
(1) User submits example.com
(2) Authorization: can user investigate this name/mode?
(3) Scope parser: normalize, classify root and allowed descendants
(4) API records job with mode, policy and input provenance
(5) Worker queries A/AAAA/NS/MX/TXT/SOA/CAA as configured
(6) Resolver adapter records answer/negative/failure precisely
(7) Normalizer saves observations and relationships
(8) Optional CT / RDAP / pDNS providers add separate evidence
(9) Analysis service evaluates hygiene and change signals
(10) UI returns result, source links, diagnostics and export
```

#### Workflow B: passive subdomain discovery

```text
Approved root
   -> selected passive source adapters
   -> candidate names and source references
   -> normalize, deduplicate, enforce descendant/ownership scope
   -> controlled optional DNS validation
   -> wildcard likelihood and source confidence
   -> current and historical asset records
   -> discoveries dashboard with evidence
```

#### Workflow C: scheduled DNS monitoring

```text
Approved monitoring policy
   -> scheduler picks jobs within budget
   -> fresh comparable snapshots
   -> stable canonical RRset comparison
   -> tentative changes
   -> context-aware confirmation / suppression
   -> finding + notifications + analyst disposition
```

#### Workflow D: SOC enrichment from a suspicious domain

```text
Suspicious domain from user/alert
   -> exact IOC source match with timestamps
   -> current DNS + historical pDNS + RDAP (as available)
   -> related IP / nameserver / certificate pivots
   -> analyst-reviewed relationship graph
   -> evidence-backed conclusion and confidence
```

**Separate evidence flow from conclusions**: a lookup result should not itself mutate an earlier analyst verdict. Findings are derived records linked to underlying observations.

---

## 11. Data Modeling for DNS Intelligence

### 11.1 Design principles

1. **Separate asset identity from DNS observations.** A domain entity can survive address changes.
2. **Store immutable events or immutable raw observations.** Analysis results can be recomputed; evidence should not silently disappear.
3. **Distinguish `current snapshot` and `historical observation`.** A convenient current view is derived from suitable recent observations and includes freshness.
4. **Time is multidimensional.** Provider event time, source first/last seen, and Argus ingestion time may be different.
5. **Retain provenance and resolution vantage.** Same name can produce different legitimate answers.
6. **Avoid global deduplication across projects/tenants without explicitly designed isolation.** Multitenant data separation must be enforced at data-access and permission levels.
7. **Represent uncertainty.** Distinguish unvalidated, negative, timed out, filtered, wildcard-like, and verified names.
8. **Never equate external host reference with approved scan scope.** Store `related_to` edges without automatically authorizing follow-on queries.
9. **Preserve schema flexibility but constrain core fields.** Use typed columns for searchable facts, JSONB for provider-specific extensions.

### 11.2 Conceptual data model

```text
Project
  ├── TargetScope (allowed roots, IP ranges, methods, approvals)
  ├── ScanJob / QueryJob
  │     └── DNSObservation (when/where/how/result)
  │             ├── AnswerRecord
  │             ├── RawArtifactReference
  │             └── ResolverVantage
  ├── Asset (Domain, FQDN, IP, nameserver, ASN, certificate)
  │     └── AssetRelationship (typed, time-bound, evidence-backed)
  ├── Source (resolver/CT/pDNS/RDAP/telemetry vendor)
  ├── DNSChangeEvent
  └── SecurityFinding
        ├── EvidenceReferences
        └── AnalystDisposition
```

**Entity vocabulary:** `domain` (registrable domain or user-defined root), `dns_name` (general FQDN), `ip_address`, `asn`, `nameserver` (DNS name with role), `certificate`, `service`, `organization` (only if independently supported). A source record may reference an asset without ownership assignment.

### 11.3 Example PostgreSQL schema (illustrative, not production-ready)

```sql
-- Illustration only: expand with tenant-wide RBAC, migrations,
-- status enums, retention rules and appropriate immutable logging.
CREATE TABLE dns_projects (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE dns_scopes (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES dns_projects(id),
    root_name TEXT NOT NULL,
    allowed_modes JSONB NOT NULL DEFAULT '["passive_lookup"]'::jsonb,
    scope_status TEXT NOT NULL DEFAULT 'pending',
    approved_by TEXT,
    approved_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    UNIQUE (project_id, root_name)
);

CREATE TABLE dns_sources (
    id UUID PRIMARY KEY,
    source_name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,        -- resolver, pdns, ct, rdap, telemetry
    provider TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE dns_assets (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES dns_projects(id),
    asset_type TEXT NOT NULL,  -- dns_name, ipv4, ipv6, asn, etc.
    canonical_value TEXT NOT NULL,
    display_value TEXT,
    scope_class TEXT NOT NULL DEFAULT 'unreviewed',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, asset_type, canonical_value)
);

CREATE TABLE dns_jobs (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES dns_projects(id),
    scope_id UUID REFERENCES dns_scopes(id),
    job_type TEXT NOT NULL,
    state TEXT NOT NULL,       -- queued, running, succeeded, partial, failed, cancelled
    requested_by TEXT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    query_budget INT,
    configuration JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_summary JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE dns_observations (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES dns_projects(id),
    job_id UUID REFERENCES dns_jobs(id),
    source_id UUID NOT NULL REFERENCES dns_sources(id),
    qname TEXT NOT NULL,
    qclass TEXT NOT NULL DEFAULT 'IN',
    qtype TEXT NOT NULL,
    resolver_identity TEXT,
    transport TEXT,
    vantage TEXT,
    observed_at TIMESTAMPTZ NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    response_status TEXT NOT NULL,  -- dns_response, timeout, network_error
    rcode TEXT,                     -- NOERROR, NXDOMAIN, SERVFAIL, etc.
    dnssec_state TEXT,              -- secure/insecure/bogus/indeterminate
    latency_ms DOUBLE PRECISION,
    ede JSONB,
    raw_artifact_ref TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE dns_answers (
    id UUID PRIMARY KEY,
    observation_id UUID NOT NULL REFERENCES dns_observations(id),
    owner_name TEXT NOT NULL,
    rrclass TEXT NOT NULL,
    rrtype TEXT NOT NULL,
    rdata_canonical TEXT NOT NULL,
    rdata_structured JSONB,
    ttl_seconds INT,
    section TEXT NOT NULL          -- answer, authority, additional
);

CREATE TABLE dns_relationships (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES dns_projects(id),
    subject_asset_id UUID NOT NULL REFERENCES dns_assets(id),
    predicate TEXT NOT NULL,
    object_asset_id UUID NOT NULL REFERENCES dns_assets(id),
    first_observed_at TIMESTAMPTZ NOT NULL,
    last_observed_at TIMESTAMPTZ NOT NULL,
    confidence TEXT NOT NULL,
    rationale TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE dns_relationship_evidence (
    relationship_id UUID NOT NULL REFERENCES dns_relationships(id),
    observation_id UUID NOT NULL REFERENCES dns_observations(id),
    PRIMARY KEY (relationship_id, observation_id)
);

CREATE TABLE dns_change_events (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES dns_projects(id),
    subject_name TEXT NOT NULL,
    qtype TEXT NOT NULL,
    resolver_vantage TEXT,
    previous_observation_id UUID REFERENCES dns_observations(id),
    new_observation_id UUID REFERENCES dns_observations(id),
    change_type TEXT NOT NULL,
    verification_state TEXT NOT NULL DEFAULT 'tentative',
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    details JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE dns_findings (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES dns_projects(id),
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    confidence TEXT NOT NULL,
    impact TEXT NOT NULL,
    triage_state TEXT NOT NULL DEFAULT 'needs_review',
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    explanation JSONB NOT NULL,
    evidence_refs JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_dns_obs_project_name_time
    ON dns_observations (project_id, qname, observed_at DESC);
CREATE INDEX idx_dns_obs_source_time
    ON dns_observations (source_id, observed_at DESC);
CREATE INDEX idx_dns_ans_owner_type
    ON dns_answers (owner_name, rrtype);
CREATE INDEX idx_dns_rel_subj
    ON dns_relationships (project_id, subject_asset_id, predicate);
CREATE INDEX idx_dns_jobs_project_state
    ON dns_jobs (project_id, state);
```

**Important schema refinements before release:**

- Use actual SQL/ORM enums or constrained lookup tables for valid statuses/types.
- Validate nonnegative TTL and latency; add foreign-key delete/retention policies.
- Add efficient normalized `INET` columns for IP assets where network/range queries are needed.
- Partition high-volume observations by time/project only when measured volumes justify it.
- Historical pDNS observations may contain a **time interval and count** rather than a single timestamp; model them in a source-history table instead of pretending they are active DNS query results.
- Consider structured normalized RRset tables or view/materialized view when repeated whole-set queries dominate.
- Add `source_first_seen`, `source_last_seen`, `source_count` where provider history requires them.
- Design tenant separation, row-level security if applicable, and ensure all queries are project-scoped.
- Do not put API tokens, sensitive client telemetry, or unrelated personal data in unrestricted JSONB.
- Record migrations, uniqueness policies, and test fixtures before writing production data.
- Persist the raw source payload only when licensing, privacy rules, and storage policies permit.

### 11.4 Historical pDNS record example

```json
{
  "provider": "illustrative-provider",
  "rrname": "app.example.com",
  "rrtype": "A",
  "rdata": ["192.0.2.10"],
  "source_first_seen": "2026-09-01T00:00:00Z",
  "source_last_seen": "2026-10-01T00:00:00Z",
  "source_count": 12,
  "argus_collected_at": "2026-11-15T00:00:00Z",
  "source_observation_scope": "provider_sensor_network",
  "note": "SYNTHETIC EXAMPLE; not an observed record"
}
```

Use reserved documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) for examples and fixtures; these are not Internet scan targets.

---

## 12. API Design and Job Orchestration

### 12.1 API contract sketch

| HTTP route (proposal) | Operation | Notes |
|---|---|---|
| `POST /api/v1/dns/lookups` | Submit bounded record lookup job | Validate project, scope, quota |
| `GET /api/v1/dns/lookups/{job_id}` | Job status and summary | Project-scoped access |
| `GET /api/v1/dns/jobs/{job_id}/observations` | Paginated raw/normalized observations | Include provenance |
| `POST /api/v1/dns/discoveries` | Start passive discovery | Distinguish passive-only from validation |
| `GET /api/v1/dns/assets` | Search DNS names/IP relationships | Filter and paginate |
| `GET /api/v1/dns/assets/{id}/history` | Historical observations | Distinct source/time columns |
| `GET /api/v1/dns/domains/{id}/relationships` | Typed relationship graph | Bound graph depth and cardinality |
| `POST /api/v1/dns/monitoring-policies` | Create approved monitoring plan | Query budgets and cancellation |
| `GET /api/v1/dns/change-events` | Change timeline | Confirmation and suppression state |
| `GET /api/v1/dns/findings` | Security posture findings | No automatic 'vulnerable' labels |
| `GET /api/v1/dns/sources/health` | Source status/limits | Never expose secret credentials |
| `POST /api/v1/dns/jobs/{id}/cancel` | Cooperative job cancellation | Idempotent stop request |
| `POST /api/v1/dns/reports` | Create report/export | Evidence-access controls |

Do not automatically take arbitrary URLs or unlimited target lists from clients; expose typed, validated request bodies and an explicit scope policy.

### 12.2 Sample lookup request

```json
{
  "project_id": "<valid-project-uuid>",
  "target": "example.com",
  "record_types": ["A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA"],
  "resolver_profile": "standard_validating",
  "mode": "current_recursive_lookup",
  "timeout_seconds": 3,
  "max_retries": 1,
  "request_idempotency_key": "<client-generated-unique-key>"
}
```

### 12.3 Sample asynchronous response

```json
{
  "job_id": "<job-uuid>",
  "state": "queued",
  "accepted_at": "2026-11-15T00:00:00Z",
  "input": {"target": "example.com", "record_types": ["A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA"]},
  "scope_validation": "approved",
  "status_url": "/api/v1/dns/lookups/<job-uuid>"
}
```

### 12.4 Job state machine

```text
created -> queued -> running -> succeeded
                         |----> partial_success
                         |----> failed
                         |----> cancelling -> cancelled
queued -------------------------------------> cancelled
```

A partial success can be normal: a record-type query may fail while others succeed. Record per-task statuses and a higher-level job summary; do not silently transform partial success into complete success.

### 12.5 Reliable processing concerns

- **Idempotency:** avoid duplicate user submissions and make repeated observation persistence safe.
- **At-least-once execution:** if using a queue, design jobs so retries do not corrupt or duplicate state.
- **Query budget:** per project, domain, resolver, provider, job, and time window.
- **Rate limiting:** honor source terms and avoid saturation of authoritative infrastructure.
- **Backoff:** bounded exponential retry with jitter for transient failures; do not retry NXDOMAIN as if it were a transport error.
- **Circuit breakers:** stop hammering a failing provider/target.
- **Timeout:** per query, per provider, per job and overall deadline.
- **Cancellation:** check cooperatively between batches and queries.
- **Source adapter isolation:** one vendor outage should not crash every job.
- **Secrets:** server-side only; reference a secret manager/configuration key rather than embedding tokens in job payloads.
- **Progress:** maintain counts for completed/failed/skipped tasks and bounded result pages.
- **Observability:** trace request → job → adapter → observation → finding with correlation IDs.

---

## 13. Implementation Notes and Safe Illustrative Examples

The examples below illustrate **controlled diagnostic lookups**, not high-volume enumeration or production-ready security services.

### 13.1 Basic manual diagnostic commands

```bash
# Standard records from a public resolver

dig @8.8.8.8 example.com A

dig @1.1.1.1 example.com AAAA

dig example.com NS

dig example.com MX

dig example.com TXT

dig example.com CAA

# Use TCP to compare transport behavior

dig +tcp example.com A

# Compare a trace through the delegation chain

dig +trace example.com NS

# Query a reverse DNS record for a documentation address

dig -x 192.0.2.10 PTR

# Examine DNSSEC-related information, where available

dig +dnssec example.com DNSKEY
```

The results will depend on real-time conditions and resolver choices. `example.com` is used here because it is a standard documentation/example domain, not because these commands have been executed as part of this report. `delv` (if installed) can help with DNSSEC validation diagnostics.

### 13.2 Python async DNS lookup example

```python
"""Illustrative bounded DNS lookup for a fixed example name."""
import asyncio
import dns.asyncresolver
import dns.exception
import dns.resolver

ALLOWED_TYPES = ("A", "AAAA", "MX", "NS", "TXT")


async def query_record(resolver: dns.asyncresolver.Resolver, name: str, rrtype: str):
    try:
        result = await resolver.resolve(name, rrtype, lifetime=3.0)
        return {
            "name": name,
            "type": rrtype,
            "status": "NOERROR",
            "records": [r.to_text() for r in result],
        }
    except dns.resolver.NXDOMAIN:
        return {"name": name, "type": rrtype, "status": "NXDOMAIN", "records": []}
    except dns.resolver.NoAnswer:
        return {"name": name, "type": rrtype, "status": "NODATA_OR_NO_ANSWER", "records": []}
    except dns.resolver.NoNameservers:
        return {"name": name, "type": rrtype, "status": "RESOLVER_FAILURE", "records": []}
    except dns.exception.Timeout:
        return {"name": name, "type": rrtype, "status": "TIMEOUT", "records": []}


async def main():
    resolver = dns.asyncresolver.Resolver()
    resolver.nameservers = ["1.1.1.1"]
    resolver.timeout = 2.0
    resolver.lifetime = 3.0
    results = await asyncio.gather(
        *(query_record(resolver, "example.com", kind) for kind in ALLOWED_TYPES)
    )
    for result in results:
        print(result)


if __name__ == "__main__":
    asyncio.run(main())
```

**Limitations of this short example:** it does not store TTLs, all response sections, DNSSEC validation, EDE, authoritative vantages, raw messages, fine-grained RCODEs, or user-defined target validation. In a production service, construct a query/response abstraction that captures the full protocol results, guards egress, enforces permissions, and uses a bounded worker pool. Consult the current dnspython API before implementation. [S41]

### 13.3 DoH integration approach

For DoH, prefer the RFC 8484 DNS wire format to maximize interoperability and preserve DNS semantics. Some providers also publish convenient JSON DNS APIs, but JSON layouts are not universally standardized and may omit advanced fields. Keep HTTP errors separate from DNS RCODEs and verify TLS and server identity. Avoid uncontrolled redirect targets and arbitrary user-supplied DoH URLs. [S15, S33–S34]

### 13.4 Async throughput without overwhelming upstream services

```text
For each approved job:
  compute safe query budget and per-provider limits
  group names/types into bounded tasks
  acquire global + per-domain + per-resolver rate permits
  resolve with deadlines
  parse and classify response
  persist observation idempotently
  release permits
  retry only safe transient failures according to policy
  stop cleanly at budget / cancellation / circuit breaker
```

Do not equate raising Python concurrency to hundreds or thousands with a faster, more accurate system. DNS resolution is affected by upstream rate limits, cache locality, EDNS behavior, network loss, resolver architecture, and provider fairness policies. ZDNS and puredns illustrate techniques for efficient large-scale operations, but Argus should not adopt internet-scale query patterns by default. [S39–S40]

---

## 14. Security Architecture and Threat Model

A DNS reconnaissance service is itself security-sensitive: a remote user could abuse a poorly scoped DNS worker to reach private infrastructure, enumerate internal domains, exhaust providers, or exfiltrate stored data.

### 14.1 Threats to account for

| Threat | Example | Required guardrail |
|---|---|---|
| Unauthorized target scanning | User submits a third-party domain for active enumeration | Scope approvals, mode-specific permissions, audit log |
| SSRF / DNS rebinding | Domain resolves to internal service, or changes after validation | Destination authorization at connection time, strict egress and redirect policy |
| DoS via query floods | Huge wordlist or high concurrency | Global/project/domain QPS budgets, job limits |
| Resolver misuse | Openly configurable recursive server or DoH endpoint | Trusted resolver allowlist, explicit operator approval |
| DNS poisoning / untrusted answers | Manipulated response from source | DNSSEC when applicable, corroboration, source trust |
| Malicious or malformed DNS records | Unexpected bytes/huge TXT/cyclic CNAME | Parser limits, safe rendering, no shell interpolation |
| Stored XSS | TXT content inserted as HTML in dashboard | Output encoding, typed rendering, CSP |
| Sensitive DNS-log leakage | Internal client and queried domains | Encryption, least privilege, bounded retention, redaction |
| API token exposure | Provider credential in client response | Server-side secret store, safe error messages |
| Cross-tenant data leakage | Wrong project authorization | Tenant-scoped queries, tests, row-level protection as needed |
| Supply-chain compromise | External scanning binary or provider SDK | Pinned versions, verified artifacts, dependency scanning |
| Misleading intelligence | Old pDNS treated as current or CDN cohost as attacker link | Provenance, timestamps, confidence, analyst review |

OWASP's SSRF guidance is especially relevant to security platforms that fetch or resolve user-supplied names. DNS rebinding means validating an IP only once is insufficient if a subsequent HTTP connection performs another unchecked resolution. Enforce allowed destination IPs at the actual connection (and on redirects/retries), while preserving correct hostname/TLS behavior. [S43]

### 14.2 Authorization model

Separate permissions such as:

- `dns:lookup:public`: bounded manual standard queries.
- `dns:discover:passive`: approved passive source access.
- `dns:verify:active`: bounded candidate validation / active DNS enumeration.
- `dns:authority:diagnostic`: direct authority queries.
- `dns:zone_transfer`: explicitly approved administrative operation.
- `dns:telemetry:read`: sensitive client-origin network observations.
- `dns:monitoring:manage`: changes to recurring schedules and budgets.
- `dns:exports:download`: potentially sensitive report/data export.

Scope should include project, allowed roots/hostnames or IP ranges, allowed methods, authorization evidence, expiry, and requested-by/approved-by metadata. **Relationship discovery must never expand the scanning scope automatically.**

### 14.3 Outbound DNS and non-DNS connections

DNS lookups to a configured resolver and HTTP requests to CT/pDNS/RDAP providers have separate outbound policies. A name obtained through DNS must not automatically trigger an HTTP probe, port scan, webhook request, zone transfer, or redirect-following connection.

- Maintain distinct resolvers and external API endpoint allowlists.
- Limit internal/private/local/metadata-service destinations unless explicitly part of an authorized internal project with network isolation.
- Validate both IPv4 and IPv6 and re-check actual connection destinations.
- Pin external provider hosts where operationally appropriate; verify TLS and certificates.
- Prevent arbitrary user-supplied hosts from becoming URL endpoints.
- Treat canonicalization, IDNA, trailing dots, IP literals, IPv6 mappings, and DNS aliases as scope-bypass candidates.

### 14.4 Data governance and privacy

DNS telemetry may expose browsing behavior, internal hostnames, employee/device identifiers and other sensitive data. Design for least data collection, least privilege, minimum useful retention, encryption, auditable access, and data deletion/export policies. External provider terms may limit storage, aggregation, redistribution, or public display of pDNS results. Partition provider-licensed datasets and annotate rights in the evidence model.

### 14.5 Operational audit and accountability

Record all job requests, approvals, mode changes, provider calls, credential configuration changes (not credential values), scope reclassifications, findings overrides, report exports, and destructive actions. Protect logs against tampering. Support clear cancellation and emergency shutoff of active jobs.

---

## 15. Dashboards and Analyst Experience

### 15.1 Proposed dashboard inventory

| Dashboard | Key sections | Most useful questions |
|---|---|---|
| **DNS Overview** | Recent jobs, findings, sources, changes, assets | Is DNS Intelligence operational? |
| **Domain Dossier** | Current RRsets, delegation, resolver differences, mail, DNSSEC | What is known about this domain now? |
| **Subdomain Explorer** | Candidate list, evidence sources, validation and wildcard states | What names were discovered and how reliable are they? |
| **DNS Relationship Explorer** | FQDN↔IP↔NS↔cert graph; temporal filters | What connects these assets? |
| **Historical DNS** | Time series, first/last seen, provider evidence | What existed at different times? |
| **DNS Changes** | Added/removed/changed record diff, confirmation, owner | What changed since baseline? |
| **DNS Security Posture** | DNSSEC, CAA, SPF/DMARC, dangling pointers | Which configuration issues warrant review? |
| **Threat DNS Investigations** | IOC matches, pivots, behavioral alerts, evidence | Does this domain connect to a threat case? |
| **Resolver Diagnostics** | Response comparison, RCODE/EDE/latency, transport | Why do resolvers disagree? |
| **Collection Operations** | Job progress, errors, quota, connector health | What failed and why? |

### 15.2 Useful UI interaction rules

- Display `Observed at: ... UTC`, resolver/source, and whether data is current or historical next to results.
- Tag `candidate`, `validated`, `wildcard-like`, `stale`, `unresolved`, `failed`, `not-in-scope` distinctly.
- Show a side-by-side resolver comparison with time and provider filters.
- Let the user inspect raw DNS output or normalized details without losing context.
- Use graph diagrams sparingly and cap graph nodes; shared IP and popular NS hubs otherwise dominate.
- Provide an 'Why was this flagged?' panel with rule ID, evidence, and false-positive considerations.
- Offer search, sorting, pagination, exporting, time-range selectors, and analyst notes.
- Do not use red badges to imply a confirmed compromise from heuristic DNS observations.

### 15.3 Example investigation screen

```text
ARGUS / DNS INTELLIGENCE / example.com

Status: Monitored | Source status: 3 of 3 healthy | Last checked: ... UTC

[Overview] [Records] [Subdomains] [History] [Relationships]
[Security] [Resolver comparison] [Evidence] [Reports]

Records
  A      [values and TTLs]     Source: Cloudflare resolver   ... UTC
  AAAA   [values and TTLs]     Source: Cloudflare resolver   ... UTC
  MX     [hosts/priorities]    Source: configured resolver  ... UTC
  NS     [zone authorities]    Source: configured resolver  ... UTC

Potential findings
  [Needs review] Unexpected NS change
      Previous source/time | New source/time | Details | Verify
  [Informational] SPF configured; investigate policy separately

Observation timeline
  provider-specific first/last seen | lookup snapshots | confirmed diffs
```

---


---

## 16. Testing, Validation, and Benchmarking

### 16.1 Why DNS testing needs more than a successful lookup

A test that `example.com` resolves once cannot establish a correct DNS Intelligence platform. Correctness includes negative responses, multi-record answers, CNAME behavior, source attribution, caching, IDNA, DNSSEC states, resolver failures, and data isolation.

Use three test tiers:

1. **Deterministic unit fixtures:** synthetic DNS messages and fake providers with known outputs.
2. **Local integration environment:** disposable authoritative/resolver test zones and a local DNS server/validating resolver. Keep it isolated from unintended networks.
3. **Controlled live tests:** small queries against authorized domains and configured providers; never make internet-scale scans part of CI.

### 16.2 Required functional test matrix

| Test category | Cases | Expected result |
|---|---|---|
| Basic records | A/AAAA/NS/MX/TXT/SOA/CAA/PTR | Type-correct parsing |
| Advanced records | DS/DNSKEY/RRSIG/NSEC/NSEC3/SRV/TLSA/SVCB/HTTPS | Type-aware structured parsing |
| Negative responses | NXDOMAIN vs NOERROR/NODATA | Separate states and cache semantics |
| Failures | Timeout, network error, refused, SERVFAIL, FORMERR | No false nonexistent-domain records |
| Protocol | UDP truncation, TCP retry, EDNS, EDE | Robust fallback and diagnostics |
| CNAME | Single chain, multiple aliases, loops, excessive depth | Valid graph, safe stopping conditions |
| Wildcards | Apex wildcard, subzone wildcard, dynamic addresses | Conservative wildcard labels |
| IDNA/PSL | Unicode input, punycode, public/private suffixes | Stable identity and safe scope checks |
| Delegation | Parent/child differences, missing glue, lame authority | Meaningful diagnostics |
| DNSSEC | Secure, unsigned, bogus, indeterminate | No false cryptographic confidence |
| Resolver differences | Different answers by resolver/time | Preserve both rather than silently overwrite |
| Passive sources | Duplicate, missing timestamps, inconsistent provider shapes | Safe normalization and source retention |
| Change detection | Stable RRset ordering, actual modification, timeout | Alert only on evidence-backed changes |
| Authorization | Out-of-scope names, forged approvals, cross-tenant access | Rejection and audit evidence |
| Egress | Rebinding, private IPv4/IPv6, redirect | Block prohibited connections |
| Privacy | Internal query logs, raw evidence and exports | Access restrictions and retention control |
| Operations | Cancellation, retries, quota limits, provider outage | Bounded, observable partial failure |

### 16.3 Independent diagnostic comparison

Compare Argus against appropriate reference tools, not merely against one public resolver:

- `dig` for record answers, RCODEs, sections, and timeouts.
- `delv` / Unbound / DNSViz for DNSSEC-related questions.
- `dnsx` for lookup and wildcard behavior under an equivalent resolver and query set.
- `subfinder` / Amass for passive candidate discovery (under equivalent source and key configuration).
- Source-native provider APIs for historical pDNS and registration responses.

**Caution:** two tools may disagree because they use different sources, caching states, DNSSEC validation policies, geography, or query timing. A tool comparison must control these factors before attributing a difference to a bug.

### 16.4 Benchmark specification

Create a controlled benchmark protocol **before** running it.

| Measure | Method | Pitfall |
|---|---|---|
| Lookups/sec | Fixed query set, bounded concurrency | Resolver cache warmth inflates apparent throughput |
| p50/p95/p99 latency | Timed completed queries | DNS upstream jitter dominates local language cost |
| Correct answer ratio | Reference answers or local fixture truth | Public DNS truth changes over time |
| Timeout/error ratio | Categorized outcomes | Treating all errors as name absence |
| CPU / RSS memory | Worker process measurement | Different caching/serialization approaches |
| Database writes/sec | Realistic observation payloads | Missing indexes/transactions distort results |
| Duplicate rate | Controlled repeated queries and source feeds | Duplicate evidence may be intentional |
| Wildcard false-positive rate | Labeled owned-zone fixtures | Simple random-label approaches may overgeneralize |
| Operational recovery | Kill worker, restart, replay jobs | At-least-once execution creates duplicates |
| Cost/query | Provider bills, hosting resources, traffic | Free quotas and vendor terms change |

**Python versus Go prototype acceptance:** identical DNS question set, comparable worker concurrency, same resolver(s), same TTL/cache conditions, equal retry/timeout policies, consistent network vantage, and identical success semantics. Do not assume the faster local CPU runtime is the faster end-to-end system.

### 16.5 Security test cases

- DNS rebinding / time-of-check vs time-of-use cases in an isolated lab.
- IDNA and Unicode lookalike handling, invalid dot variants, trailing dots, mixed case.
- Subdomain boundary (`example.com` versus `notexample.com`).
- Names resolving to loopback, link-local, RFC1918, unique-local IPv6, metadata-service-like addresses.
- Hostname→CNAME→private destination changes.
- Unexpected HTTP redirects in CT/RDAP/pDNS adapters.
- TXT records containing JavaScript-like markup and control characters (verify safe UI escaping).
- Extremely large answers, malformed RDATA, CNAME loops, deeply nested labels.
- Provider credential leakage through error logs or exported raw payloads.
- Very large query lists, repeated jobs and quota circumvention.
- Analyst viewing a record from a different tenant/project.

### 16.6 Observability and service objectives

Expose metrics such as:

```text
argus_dns_queries_total{qtype,source,outcome}
argus_dns_lookup_duration_seconds{source,qtype}
argus_dns_jobs_total{state,mode}
argus_dns_job_queue_lag_seconds
argus_dns_provider_errors_total{provider,category}
argus_dns_provider_quota_remaining{provider}
argus_dns_findings_total{rule_id,triage_state}
argus_dns_observations_ingested_total{source}
argus_dns_outbound_blocked_total{reason}
```

Keep high-cardinality names, raw IP addresses, and private query contents **out of metric labels**. Metrics, logs and traces themselves can contain sensitive operational information, so limit access and retention.

Define initial target service objectives only after the first prototype (for example bounded job completion time under a representative approved workload). Do not publish performance claims without measured evidence.

---

## 17. Research-to-Implementation Plan for Argus

This plan is designed for **learning cybersecurity fundamentals and building a portfolio-worthy system**, not for launching a full commercial DNS intelligence service immediately.

### Phase 0 — Existing codebase audit

**Research:** inventory existing languages, DNS integrations, endpoints, schemas, worker topology, tests and dashboards. Determine whether any tools already satisfy requirements.  
**Deliverable:** `ARGUS_DNS_AS_IS_AUDIT.md` with evidence-linked code paths, current defects and reuse choices.  
**Exit criteria:** no unverified claims about what Argus currently uses; a migration/no-migration recommendation.

### Phase 1 — Protocol learning and resolver prototype (P0)

**Learn:** DNS hierarchy, iterative/recursive resolution, RRsets, message flags, negative caching, TCP fallback, EDNS, DNSSEC semantics.  
**Build:** one bounded DNS lookup service with type-aware results, configurable trusted resolver, controlled timeouts and meaningful errors.  
**Tests:** A/AAAA/TXT/MX/NS/SOA/CAA; NXDOMAIN vs NODATA; timeout/refused/SERVFAIL; CNAME chain; AAAA handling.  
**Deliverable:** reproducible local DNS-resolution lab, tests, annotated design note.  
**Exit criteria:** reference outputs agree under controlled conditions and failures are correctly represented.

### Phase 2 — Durable evidence and domain dossier (P0)

**Build:** PostgreSQL schema and migrations, source and observation metadata, job states, provenance, initial React dashboard.  
**Learn:** transactions, relationships, indexing, schema evolution, secure input validation.  
**Exit criteria:** every displayed result can be traced to source, time, qtype and resolver; replaying a job does not corrupt data.

### Phase 3 — Passive discovery and verification (P1)

**Build:** at least one passive candidate adapter (for example an appropriate approved CT source), scope checks, duplicate merge, low-volume resolution validation, wildcard handling, candidate states.  
**Learn:** OSINT source limitations, provider APIs, IDNA, PSL, asynchronous I/O and false positives.  
**Exit criteria:** candidate/validated/wildcard-like states are visibly distinct and source attribution is maintained.

### Phase 4 — DNS security posture and changes (P2)

**Build:** DNSSEC/delegation diagnostics using existing validated tools, basic CAA/SPF/DMARC assessments, current snapshot diffing, notification deduplication, authorized scheduled monitoring.  
**Learn:** secure DNS, email authentication and temporal reasoning.  
**Exit criteria:** findings have reproducible evidence, explicit limitations and analyst review status.

### Phase 5 — Historical intelligence and threat correlation (P3)

**Build:** one licensed pDNS provider adapter (if access exists), registration lookups with RDAP, timeline, IOC correlation, evidence graph, export.  
**Learn:** data licensing, historical semantics, uncertainty and analytic validation.  
**Exit criteria:** source first/last seen is never confused with current DNS results; shared infrastructure does not automatically create attribution claims.

### Phase 6 — Optional enterprise DNS telemetry (P4)

**Only when an authorized data source exists.** Ingest approved Zeek/resolver logs; baseline clients and domains; build a small set of explainable, tunable detections for DNS tunneling/DGA-like behavior; measure false positives. [S44, S48, S56]

**Exit criteria:** the detection can show the underlying authorized client telemetry and be evaluated on labelled benign and suspicious test data. Do not simulate real-world detection accuracy from a handful of synthetic examples.

### 17.1 Learning checklist by competency

| Competency | Demonstration task |
|---|---|
| Networking | Explain iterative DNS and inspect flags, referrals and caching |
| Secure coding | Prevent unsafe target, URL and network destination handling |
| API engineering | Design typed input/output contracts, job lifecycle, cancellation |
| Data modeling | Explain asset vs observation vs relationship vs finding |
| Systems design | Describe worker orchestration, rate limits and failure recovery |
| Security research | Explain DNSSEC trust, mail records, CT, and pDNS limitations |
| Threat intelligence | Assess strength of DNS correlation without false attribution |
| Frontend | Build an investigation dossier with evidence and time controls |
| Testing | Construct deterministic fixtures for DNS errors and edge cases |
| Portfolio presentation | Demonstrate an authorized end-to-end query and justify architecture |

### 17.2 Proposed Architecture Decision Records (ADRs)

| ADR | Decision to research | Candidate options |
|---|---|---|
| `ADR-DNS-001` | Main DNS implementation language | Python / Go |
| `ADR-DNS-002` | DNS query library | dnspython / miekg/dns / existing CLI integration |
| `ADR-DNS-003` | Current vs historical evidence model | Separate tables / unified event with typed semantics |
| `ADR-DNS-004` | Primary storage | PostgreSQL / alternatives only with workload evidence |
| `ADR-DNS-005` | Job orchestration | DB-backed worker / Celery / other queue |
| `ADR-DNS-006` | Resolver selection and privacy | Trusted fixed resolvers / local Unbound / private managed resolver |
| `ADR-DNS-007` | Passive source integration | Provider adapters / approved open-source tool integration |
| `ADR-DNS-008` | DNSSEC validation | Existing validating resolver / diagnostic library |
| `ADR-DNS-009` | Authorization and target-scope engine | Explicit approval rules and per-mode controls |
| `ADR-DNS-010` | Historical data and licensing | Provider-specific storage/retention restrictions |

### 17.3 Definition of done for the first useful release

A first release is complete when an authorized analyst can:

1. Create/select a project and an approved domain scope.
2. Request a bounded multi-type DNS lookup.
3. See an accurate distinction between answers, absent types and failures.
4. Inspect query time, source, resolver, raw/structured evidence and result freshness.
5. Start a passive discovery job and distinguish candidate from verified names.
6. See wildcard-like results flagged rather than silently accepted.
7. View relationships and a simple historical change comparison.
8. Export a reproducible report explaining what was observed and what remains uncertain.
9. Demonstrate tests for negative responses, safe scope enforcement and job failures.
10. Explain why the architecture was chosen and which capabilities remain intentionally deferred.

That is a stronger portfolio deliverable than a visually large dashboard with unvalidated claims.

---

## 18. Research Questions Still Requiring Prototypes or Codebase Evidence

This report answers **what** should be built and proposes **how**. These remain open until the current Argus repository and target use cases are known:

1. Does Argus already have PostgreSQL, Redis, a frontend framework or workers? Reuse may be preferable to replacement.
2. What is the smallest authorized workload: a single domain, tens of domains, or many enterprise assets?
3. Will Argus collect public DNS only, or be deployed inside a corporate network with explicit permission to ingest client DNS logs?
4. What specific passive DNS providers, CT sources and RDAP services are legally and financially available?
5. Does the product need a local validating resolver, or is trusted external recursion sufficient for its early release?
6. Which DNS data will be retained, for how long, and under which contractual/privacy conditions?
7. Must the platform run fully offline, behind a corporate proxy, or in cloud environments with egress restrictions?
8. Are multiple users/tenants required immediately, or can a simpler single-user mode suffice while maintaining clean boundaries?
9. What is the expected concurrent job budget and what is acceptable latency/cost?
10. What constitutes trustworthy ownership of an asset in Argus? DNS associations are insufficient by themselves.
11. Is the first priority attack-surface recon, DNS security posture, or internal DNS threat analytics? These imply different data-source costs and designs.
12. Which tools and dependencies have licenses that permit commercial or redistributed use, if Argus becomes public?
13. Is a dedicated Go resolver necessary? Answer with benchmarks before implementing one.
14. How should Argus share normalized DNS relationships with reconnaissance and threat-intelligence modules without creating circular dependencies?
15. How should false positives and contradictory observations be reviewed and corrected by an analyst?

---

## 19. Practical DNS Intelligence Investigation Scenarios

### Scenario A — Domain-to-IP resolution does not make a website accessible by IP

**Observation:** `www.example.com` resolves to an address but visiting `http://<address>/` or `https://<address>/` does not show the expected website.

**Possible explanations:** virtual hosting based on HTTP `Host`; TLS Server Name Indication (SNI) chooses a certificate/site by hostname; reverse proxy or CDN routes requests by host; HTTPS requires certificate identity matching; IP may front many customers; HTTP may redirect to a hostname; or the server may not offer the service at all. DNS resolves names; it does not guarantee that an application accepts a bare-IP request.

**Argus insight:** present the DNS resolution independently from any authorized HTTP service fingerprint. If a service module is used, connect using an approved address while retaining appropriate hostname/SNI and TLS verification; apply SSRF and scope controls at connection time. [S43]

### Scenario B — Newly discovered subdomain

**Observation:** A CT source lists `staging.example.com`.

**Workflow:** save CT evidence → check whether approved scope includes the name → validate selected DNS types at a safe rate → compare against wildcard controls → classify candidate/current resolution → optionally open a separate authorized service investigation. **Finding:** a discovered candidate, not automatically a publicly exposed vulnerability. [S26]

### Scenario C — Unexpected DNSSEC breakage

**Observation:** A validating recursive resolver returns SERVFAIL while a diagnostic query shows DNSKEY or RRSIG material.

**Workflow:** inspect EDE where available; obtain parent DS and child DNSKEY; verify with trusted DNSSEC diagnostic software; check signature validity, trust anchors, time and resolver behavior. **Finding:** a possible chain-validation problem with validation evidence, not merely a generic outage. [S08–S12]

### Scenario D — Incident involving suspicious domains

**Observation:** A SOC alert contains a domain name suspected of command-and-control activity.

**Workflow:** validate exact indicator and time → current DNS evidence → historical pDNS provider with source-specific first/last seen → known malware/IOC context → compare related infrastructure cautiously → if authorized, correlate actual network DNS logs and endpoint processes. **Finding:** explain the strength and weaknesses of the evidence; sharing an IP is not enough to attribute malicious intent. [S29, S44]

### Scenario E — Possible SaaS subdomain takeover

**Observation:** A customer-owned CNAME points to a provider endpoint that appears to have been deprovisioned.

**Workflow:** record DNS edge → confirm target provider and documentation → perform noninvasive provider-specific status verification → request asset-owner confirmation → classify as candidate or confirmed configuration risk only with adequate evidence. Never automatically claim the external target resource. [S47]

---

## 20. Common Mistakes and Technical Myths

1. **'DNS Intelligence is an API call to 8.8.8.8.'** False; current resolution is one data source, while intelligence requires context, provenance and analysis.
2. **'Passive DNS means standard DNS lookup.'** False; historical pDNS is based on prior observations from a collection system.
3. **'Every subdomain in CT is currently live.'** False; certificates show past issuance-related names and patterns.
4. **'NXDOMAIN and NODATA are the same.'** False; one is name nonexistence, the other missing requested type at a name that may exist.
5. **'A timeout means the domain does not exist.'** False; timeout is a transport/processing failure.
6. **'TTL is how long a record has existed.'** False; it governs cache lifetime, not creation age.
7. **'A shared IP shows related organizations or actors.'** False; CDNs and shared hosting generate vast unrelated clusters.
8. **'PTR reveals ownership.'** False; reverse DNS is one published name association that needs corroboration.
9. **'DoH means DNSSEC.'** False; transport confidentiality and data authentication are separate.
10. **'DNSSEC prevents phishing or malicious domains.'** False; signed malicious DNS data can be authentic DNS data.
11. **'Any short TTL means fast flux.'** False; ordinary CDNs and load balancers use short TTLs.
12. **'High entropy proves DGA/tunneling.'** False; benign random identifiers are common.
13. **'No CAA means the website is vulnerable.'** Unsupported; it indicates an absent optional issuance control.
14. **'A dangling CNAME is always exploitable.'** False; provider claim protections vary.
15. **'The last two DNS labels are always the registrable domain.'** False; public suffixes can contain several labels.
16. **'Source first seen is the date a name was created.'** False; it is first observation within a source's coverage.
17. **'Every DNS relationship is an authorized scan target.'** False; scope must be independently established.
18. **'An impressive graph proves a useful security product.'** False; graphs require reliable identity, temporal filtering and analyst-relevant evidence.
19. **'More requests mean better reconnaissance.'** False; saturation, cache effects and wildcard pollution can reduce quality.
20. **'Implementing your own DNS recursive resolver is the best learning path for Argus.'** Not initially: study internals and prototype in a lab, but reuse mature validators/clients in a reliable product.

---

## 21. Glossary

| Term | Concise definition |
|---|---|
| **AD/CD/DO** | DNSSEC-related flags: authenticated data, checking disabled, DNSSEC OK |
| **A/AAAA** | IPv4 and IPv6 address record types |
| **ASN** | Autonomous System Number; a routing identity, not proof of website ownership |
| **Authoritative** | A server/view serving zone content under its authority |
| **AXFR / IXFR** | Full / incremental zone transfer mechanisms |
| **Bailiwick** | DNS trust/context boundary used when accepting referral-related data |
| **CAA** | Certificate Authority Authorization record |
| **CNAME** | An alias for a DNS name |
| **CT** | Certificate Transparency logging ecosystem |
| **DGA** | Domain Generation Algorithm |
| **DNAME** | Domain-name subtree alias record |
| **DNSSEC** | DNS Security Extensions for integrity/origin authentication |
| **DoH / DoT / DoQ** | DNS over HTTPS / TLS / QUIC |
| **ECS** | EDNS Client Subnet, which can affect geographic answers and privacy |
| **EDNS** | Extensions to DNS message functionality |
| **EDE** | Extended DNS Error option for more descriptive failure context |
| **FQDN** | Fully qualified domain name |
| **FCrDNS** | Forward-confirmed reverse DNS |
| **Glue** | Parent-side address information needed for resolving certain delegations |
| **IDNA** | Internationalized Domain Names in Applications |
| **IOC** | Indicator of Compromise; interpretation needs provenance and context |
| **NODATA** | Name may exist but lacks the requested RR type |
| **NXDOMAIN** | DNS name does not exist in the responding DNS view |
| **pDNS** | Passive DNS: previously observed DNS information |
| **PSL** | Public Suffix List |
| **PTR** | Reverse-address name record |
| **QNAME/QTYPE** | Queried name/type |
| **RCODE** | DNS response code |
| **RDAP** | Registration Data Access Protocol |
| **Resolver** | Component answering or pursuing DNS queries |
| **RR / RRset** | Resource record / a set of records sharing owner, class and type |
| **RRSIG / DS / DNSKEY** | Core DNSSEC signature/delegation/key records |
| **SNI** | TLS Server Name Indication, relevant to virtual hosting |
| **SOA** | Start of Authority record for a zone |
| **SVCB/HTTPS** | Service binding DNS record types |
| **TTL** | Time to live; a DNS caching lifetime |
| **Zone** | Administratively served subtree of the DNS namespace |

---

## 22. Research Sources and Further Reading

**Source hierarchy:** RFCs/IANA/ICANN standards and registries for protocol facts; official tool/library docs for implementation features; MITRE and OWASP for security concepts; provider documentation for service capabilities and access. References were consulted for this report in November 2026. Vendor access, versions, pricing and limitations must be checked again before integration.

### A. DNS fundamentals, records and protocol correctness

- **[S01]** IETF RFC 1034 — Domain Names: Concepts and Facilities. https://www.rfc-editor.org/rfc/rfc1034.html
- **[S02]** IETF RFC 1035 — Domain Names: Implementation and Specification. https://www.rfc-editor.org/rfc/rfc1035.html
- **[S03]** IETF RFC 9499 — DNS Terminology (updated terminology; replaces RFC 8499). https://www.rfc-editor.org/rfc/rfc9499.html
- **[S04]** IETF RFC 2308 — Negative Caching of DNS Queries. https://www.rfc-editor.org/rfc/rfc2308.html
- **[S05]** IETF RFC 9520 — Negative Caching of DNS Resolution Failures. https://www.rfc-editor.org/rfc/rfc9520.html
- **[S06]** IETF RFC 6891 — Extension Mechanisms for DNS (EDNS(0)). https://www.rfc-editor.org/rfc/rfc6891.html
- **[S07]** IETF RFC 7766 — DNS Transport over TCP: Implementation Requirements. https://www.rfc-editor.org/rfc/rfc7766.html
- **[S08]** IETF RFC 8914 — Extended DNS Errors. https://www.rfc-editor.org/rfc/rfc8914.html
- **[S25]** IETF RFC 4592 — The Role of Wildcards in the Domain Name System. https://www.rfc-editor.org/rfc/rfc4592.html
- **[S49]** IANA — Domain Name System (DNS) Parameters registry. https://www.iana.org/assignments/dns-parameters/
- **[S50]** IETF RFC 7871 — Client Subnet in DNS Queries (ECS). https://www.rfc-editor.org/rfc/rfc7871.html
- **[S53]** IETF RFC 2181 — Clarifications to the DNS Specification. https://www.rfc-editor.org/rfc/rfc2181.html

### B. DNSSEC, privacy and modern DNS

- **[S09]** IETF RFC 4033 — DNS Security Introduction and Requirements. https://www.rfc-editor.org/rfc/rfc4033.html
- **[S10]** IETF RFC 4034 — Resource Records for DNS Security Extensions. https://www.rfc-editor.org/rfc/rfc4034.html
- **[S11]** IETF RFC 4035 — Protocol Modifications for DNS Security Extensions. https://www.rfc-editor.org/rfc/rfc4035.html
- **[S12]** IETF RFC 9364 — DNS Security Extensions (DNSSEC) Best Current Practice. https://www.rfc-editor.org/rfc/rfc9364.html
- **[S13]** IETF RFC 5155 — DNSSEC Hashed Authenticated Denial of Existence (NSEC3). https://www.rfc-editor.org/rfc/rfc5155.html
- **[S14]** IETF RFC 9156 — DNS QNAME Minimisation. https://www.rfc-editor.org/rfc/rfc9156.html
- **[S15]** IETF RFC 8484 — DNS Queries over HTTPS (DoH). https://www.rfc-editor.org/rfc/rfc8484.html
- **[S16]** IETF RFC 7858 — DNS over TLS (DoT). https://www.rfc-editor.org/rfc/rfc7858.html
- **[S17]** IETF RFC 9250 — DNS over Dedicated QUIC Connections (DoQ). https://www.rfc-editor.org/rfc/rfc9250.html
- **[S18]** IETF RFC 9460 — Service Binding and Parameter Specification via DNS (SVCB/HTTPS). https://www.rfc-editor.org/rfc/rfc9460.html
- **[S52]** IETF RFC 6698 — DANE/TLSA. https://www.rfc-editor.org/rfc/rfc6698.html

### C. Mail and certificate controls

- **[S19]** IETF RFC 8659 — CAA Resource Record. https://www.rfc-editor.org/rfc/rfc8659.html
- **[S20]** IETF RFC 7208 — Sender Policy Framework (SPF). https://www.rfc-editor.org/rfc/rfc7208.html
- **[S21]** IETF RFC 6376 — DomainKeys Identified Mail (DKIM). https://www.rfc-editor.org/rfc/rfc6376.html
- **[S22]** IETF RFC 7489 — DMARC. https://www.rfc-editor.org/rfc/rfc7489.html
- **[S26]** IETF RFC 9162 — Certificate Transparency Version 2.0 (concepts and logging design). https://www.rfc-editor.org/rfc/rfc9162.html

### D. Zone transfers, registration and historical DNS

- **[S23]** IETF RFC 5936 — DNS Zone Transfer Protocol (AXFR). https://www.rfc-editor.org/rfc/rfc5936.html
- **[S24]** IETF RFC 1995 — Incremental Zone Transfer (IXFR). https://www.rfc-editor.org/rfc/rfc1995.html
- **[S27]** ICANN — RDAP Overview and WHOIS Transition. https://www.icann.org/en/contracted-parties/registry-operators/resources/registration-data-access-protocol
- **[S28]** IETF RFC 9082 / RFC 9083 — RDAP Query Format / JSON Responses. https://www.rfc-editor.org/rfc/rfc9082.html ; https://www.rfc-editor.org/rfc/rfc9083.html
- **[S29]** MITRE ATT&CK Data Component DC0096 — Passive DNS. https://attack.mitre.org/datacomponents/DC0096/
- **[S30]** DomainTools DNSDB — Passive DNS FAQ and data concepts. https://docs.domaintools.com/api/dnsdb/faq/
- **[S31]** CIRCL — Passive DNS service/access. https://new.circl.lu/services/passive-dns/
- **[S32]** Spamhaus — Passive DNS API documentation. https://docs.spamhaus.com/pdns/docs/source/000-WO/Passive_DNS_API.html
- **[S51]** IETF Internet-Draft — Passive DNS Common Output Format (draft; not an RFC). https://datatracker.ietf.org/doc/draft-dulaunoy-dnsop-passive-dns-cof/

### E. Resolvers and open-source implementation references

- **[S33]** Google Public DNS overview / DoH API. https://developers.google.com/speed/public-dns/docs/intro ; https://developers.google.com/speed/public-dns/docs/doh/json
- **[S34]** Cloudflare — DoH API requests for 1.1.1.1. https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/
- **[S35]** Quad9 — Service overview, secure resolver properties. https://docs.quad9.net/
- **[S36]** OWASP Amass official documentation and Open Asset Model. https://owasp-amass.github.io/docs/
- **[S37]** ProjectDiscovery subfinder official repository. https://github.com/projectdiscovery/subfinder
- **[S38]** ProjectDiscovery dnsx official package documentation. https://pkg.go.dev/github.com/projectdiscovery/dnsx
- **[S39]** puredns repository and wildcard-resolution design. https://github.com/d3mondev/puredns
- **[S40]** ZDNS repository and architecture. https://github.com/zmap/zdns ; https://github.com/zmap/zdns/wiki
- **[S41]** dnspython asynchronous APIs. https://dnspython.readthedocs.io/en/latest/async.html ; https://dnspython.readthedocs.io/en/latest/async-resolver-class.html
- **[S42]** miekg/dns Go package. https://github.com/miekg/dns
- **[S55]** NLnet Labs — Unbound recursive, validating DNS resolver. https://unbound.docs.nlnetlabs.nl/en/latest/
- **[S57]** DNSViz — DNSSEC visualization. https://dnsviz.net/
- **[S58]** CoreDNS — Plugins architecture. https://coredns.io/manual/plugins/
- **[S59]** MISP Modules — CIRCL Passive DNS enrichment. https://misp-project.org/modules/

### F. Security, threat behavior and operational evidence

- **[S43]** OWASP — Server Side Request Forgery Prevention Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- **[S44]** MITRE ATT&CK T1071.004 — Application Layer Protocol: DNS. https://attack.mitre.org/techniques/T1071/004/
- **[S45]** MITRE ATT&CK T1568.002 — Domain Generation Algorithms. https://attack.mitre.org/techniques/T1568/002/
- **[S46]** MITRE ATT&CK T1568.001 — Fast Flux DNS. https://attack.mitre.org/techniques/T1568/001/
- **[S47]** Microsoft Learn — Prevent Dangling DNS Entries and Subdomain Takeover. https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover
- **[S48]** MITRE ATT&CK DET0400 — Behavioral DNS Tunneling Detection. https://attack.mitre.org/detectionstrategies/DET0400/
- **[S56]** Zeek — `dns.log` official documentation. https://docs.zeek.org/en/current/reference/logs/dns.html

### Suggested reading order for the Argus developer

**Foundations:** S01 → S02 → S03 → S04 → S06 → S08.  
**Resolution security:** S09 → S12 → S13 → S14 → S15 → S16 → S17 → S18.  
**Recon and evidence:** S36 → S37 → S38 → S39 → S29 → S30 → S26.  
**Threat hunting:** S44 → S48 → S45 → S46 → S56.  
**Build architecture:** S41 → S42 → S55 → S43 → S47.  

---

## Final Research Conclusion

**Argus should treat DNS as an evidence-rich intelligence domain, not a single lookup utility.** The highest-value initial product is a trustworthy flow from approved names → DNS observations → source-attributed relationships → basic security/temporal analyses → analyst-ready reports. The technical challenge is not simply collecting more names; it is preserving correctness, controlling queries, distinguishing live and historical evidence, avoiding false confidence, and making findings explainable.

**Recommended immediate next task (no major code changes):** audit the current Argus codebase and write **ADR-DNS-001 (language), ADR-DNS-002 (resolver library), and ADR-DNS-003 (data model)** against this research. After that, implement a small, testable DNS-resolution prototype using an approved lab target; compare it with an independent reference tool before adding passive discovery or any advanced scanning capability.

*End of research document.*
