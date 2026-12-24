# TriageLens 2.0 analyst guide

A new email alert mentions one URL. Two other tickets and a research bulletin may mention its destination under different names. Use the queue to decide which evidence deserves a closer look, then record a human decision.

## Five-minute walkthrough

Start the [local app](../README.md#run-with-docker-compose). Open [Incidents & reports](http://localhost:4200/) and choose **Sign in or create account**. The first local account administers this installation. Choose **Open incident queue**. On an empty queue select **Load 12 demo records**. On a populated one, first open **Demo library**. The library uses synthetic, reserved indicators. It requires no credentials for external services.

| Step | Action | Expected result |
|---|---|---|
| 1 | Open INC-421 and inspect the top indicator | The simulated destination domain scores 9/10. Two public sources count as one group. A simulated SOC review adds corroboration. The decision is pending. |
| 2 | Open ATT&CK and export Navigator JSON | Three inferred techniques show the phrases and line numbers that triggered the rules. |
| 3 | Open Relationships, then return to Threat map | The two-hop chain from INC-421 ends at the same URL as INC-425 and INT-101. |
| 4 | Select the destination node, then switch to Repeated indicators or Networks | Click through to source records. An IP range alone does not establish attribution. |
| 5 | Open INC-426, then INC-427 | One lookup timed out. The other record has conflict evidence. Both require human review. |
| 6 | Open INC-422 and enable the organization skill | The example matches CHG-104. Verify the sample change window, select a decision, enter a reason and save. No action leaves TriageLens. |
| 7 | Inspect Activity and export JSON | Review the evidence snapshot and recorded decision. Sign out and back in to verify persistence. |

![The incident queue with simulated verdicts, risk scores, and decision states](images/queue.png)

## What happens to a ticket

```mermaid
flowchart TD
  A[Ticket or report] --> B{Input}
  B -->|Plain text or JSON| C[Review submitted text]
  B -->|PDF, DOCX or TXT| D[Bounded text extraction worker]
  B -->|Approved publisher, opt-in| D
  D --> C
  C --> E[Save original text and deduplicate]
  E --> F[Extract candidate indicators and ATT&CK references]
  F --> G{Approved enrichment?}
  G -->|No| H[Local evidence only]
  G -->|Yes| J[Validate every selection and provider]
  J --> K[Passive lookup or local feed comparison]
  K --> L[Assess evidence by source group]
  H --> L
  V[Analyst checks inventory and activity] --> L
  S[Separate demo library] --> M[Simulated observations]
  M --> L
  L --> N[Score, confidence and check completion]
  N --> O[Analyst checks evidence, relationships and context]
  O --> P[Record decision, reason and review history]
```

**Workspace records** hold actual analyst submissions. **Demo library** holds fixed examples and simulated observations. The queues and their relationship maps are separate. A user submission containing the same indicators as a demo never receives its fixture score.

**Quick check** at `/triage` is an independent browser-only scratchpad. Its two examples use simplified explanations. Edits discard their simulated verdicts. Closing the page clears the review.

## Bring your own report

Choose **New investigation**. Select **Incident** for a ticket with severity or **Threat report** for published research. Enter a title, an optional reference and the text. You can also import a document. Review the extracted text for errors and secrets before selecting **Save and analyze**.

### Reproduce a shared destination

Use these two synthetic files from the repository. Import each in a separate **New investigation** using **Import document**. Set the reference and severity in the form.

| File | Type | Reference | Severity |
|---|---|---|---|
| [mail-alert.txt](examples/mail-alert.txt) | Incident | INC-7001 | P3 |
| [billing-report.json](examples/billing-report.json) | Threat report | INT-7002 | — |

1. Return to **Workspace records**. Open **Threat map → Redirects**. The two starting URLs lead to different paths.
2. Select **Destination hosts**. Both paths end at `portal[.]example`. Select the node to view both records. **Repeated indicators** also shows the address `192[.]0[.]2[.]45`.
3. Import the ticket again with the same reference. TriageLens reopens the original. The queue still has two records for this exercise.

Both records remain unscored without supporting evidence, even if the demo uses the same host. JSON contributes string values to extraction. TriageLens does not execute embedded code or follow the reported redirects.

- Input limits are 4 MB, 50,000 characters, 80 PDF pages and 250 distinct indicators. Password-protected PDFs, scanned pages without text, legacy DOC files and macro-enabled documents are outside the supported formats.
- PDF and DOCX imports preserve extracted text. The original binary stays out of the database. A source line points into the reviewed text, or into the sequence of extracted JSON string values.
- The parser recognizes IPv4, IPv6, ASCII domains, URLs, email addresses, MD5, SHA-1, SHA-256 and CVE identifiers. It normalizes common defanging and groups repeated candidates. Filenames, version strings and quoted examples may be false matches.
- URL rows strip credentials, query strings and fragments. The saved original can still contain sensitive information. Review titles, notes, email addresses and paths before sharing or exporting.
- Same user, dataset, type, reference and normalized text return the existing record. A new title or change to the sharing checkbox alone does not modify an existing record.
- By default, submissions are private to their creator. **Share** includes the original text and future decisions. The deployment represents one organization. Administrators manage shared access under **Workspace access**. Use separate installations for separate organizations.

## Explain a verdict

![Expanded indicator evidence, the analyst review panel and optional simulation](images/investigation.png)

Rule version `triage-1.1` ranks evidence for analyst attention. A score of 9 does not mean a 90% likelihood of compromise.

| Signal | Contribution |
|---|---|
| At least five VirusTotal malicious detections or an exact ThreatFox or MalwareBazaar match | 7 |
| One to four VirusTotal malicious detections, AbuseIPDB score of at least 75, malicious GreyNoise classification, matching URLhaus host records, local OpenPhish path match or known exploited CVE | 5 |
| Simulated local SOC confirmation of a domain or file in the demo library | 5 |
| Suspicious VirusTotal findings without malicious detections | 4 |
| Verified inventory for a selected indicator, or a simulated change record in the demo | 1 |
| Registration age, certificate history, network exposure, EPSS and historical redirect context | Context only |
| Unavailable, failed or empty lookup | No points and no benign inference |

Use the strongest signal for an indicator, then add two points if at least two distinct groups provide signals of five or above. Cap the result at ten. VirusTotal and abuse.ch providers share one group because aggregation may repeat upstream evidence. Source grouping cannot prove independence. Observations older than 90 days are contextual except for KEV membership. Some adapters use collection time if upstream dates are missing.

In **INC-421**, VirusTotal and ThreatFox both contribute seven points from the same group. Their combined score remains seven. The separate five-point simulated SOC confirmation earns the two-point bonus, taking the score to nine. The SOC observation exists only in the demo. No internal SOC system is connected.

The highest indicator score sets ticket risk. Scores of eight or above recommend **Malicious**. Four through seven recommend **Suspicious**. A direct positive/negative conflict makes the recommendation **Inconclusive** even when the risk is elevated. Complete positive inventory evidence can support **Likely benign**. A verified activity covering the incident can support **Likely false positive**. Real tickets never receive a benign assessment merely because a provider returned no matches.

**Checks complete** divides successful or empty responses by requested checks. A provider returning no match counts as completed. **Scored indicators** separately shows how many candidates have useful scoring evidence. Confidence is ordinal. Missing checks, conflicts or no scored evidence give Low confidence. High requires a score of at least eight, complete checks and a score for every candidate. The other supported cases show Medium.

## Verify a workspace incident

An analyst or administrator can verify local evidence on an open P3 or P4 incident. The incident body is untrusted. A reference to an approved change in the text never counts as proof. This workflow records a human check against trusted records. It has no connection to an inventory or change-management system.

Try this exercise using **New investigation**. The references and dates below are fictitious.

1. Select **Incident** and **P4**. Use reference `INC-7010`, title `Workstation update` and source text `Scheduled patch activity on 192.0.2.18`. Save the incident. Expect **Inconclusive** with no score.
2. In **Local evidence**, expand **Verify local records**. Enter inventory reference `CMDB-238` and check the address. On a real investigation, select only indicators independently verified in that inventory.
3. Select **Approved activity explains the alert**. Enter a separate approval reference `CHG-804`. Use 1 January 2026 for all three dates. Set the event to 03:30 UTC, the window start to 03:00 and the end to 04:00. The event must be in the past, inside the approved window and strictly before its end. The maximum window is 31 days.
4. Record what you verified and confirm the check. Select **Save verification**. The recommendation becomes **Likely false positive**, risk is 1/10 and the decision stays **Pending**. Complete inventory without an activity approval can support **Likely benign**.
5. Open **Revise verification**, enter the reason for withdrawal and select **Remove verification**. The original verdict returns. Under **Activity** inspect the two snapshots. A replacement verification supersedes the previous selection for this ticket.

![A P4 incident remains pending after the analyst verifies an approved change](images/verification.png)

Partial coverage, a failed lookup, an ATT&CK mapping, a redirect or a CVE prevents a favorable recommendation. A conflicting provider finding keeps the risk visible and the verdict inconclusive. Later lookups retain the analyst evidence. Every update requires the current revision. Closure always requires a separate decision. A low score describes the available signals and cannot establish safety.

## Investigate repeated infrastructure

![Three initial URLs leading to one shared destination in the demo library](images/redirects.png)

**IOC explorer** lists unique candidates, peak risk, first and last submission dates, observed network context and links to source records. Search by address, prefix, ASN, title, reference or technique. Filters apply to the current dataset. Use **Load next 100** before drawing conclusions about a larger queue.

**Redirects** groups adjacent hops reported on the same line. Supported separators include `->`, `→`, `HTTP 302 ->`, `[307]`, `redirected to` and `redirects to`. JSON fields named `redirect_chain`, `redirectChain` or `redirects` can contain an ordered array of URLs. Each explicit chain counts as one extracted line. Ordinary URL lists never establish a redirect. For example, paste this JSON into a new threat report.

```json
{"redirect_chain":["hxxps://start[.]example/","hxxps://relay[.]example/r","hxxps://portal[.]example/end"]}
```

Open **Relationships** for both hops and **Threat map** for the shared endpoint. **Destination hosts** compares hostnames even if paths differ. **Relationships** preserves individual observations and source lines. Historical urlscan results can show submitted and final URLs. Intermediate hops cannot be reconstructed from endpoints alone. Provider results and reported chains do not establish current behavior.

**Networks** groups IPv4 /24 and IPv6 /48 prefixes for visual review. Verify ownership separately. ASNs appear only with provider evidence. Select a node to see its records. The graph shows up to 24 redirect paths or 48 other relationships at a time. Narrow the filters for dense datasets.

## Inspect ATT&CK mappings

![The incident view showing inferred behavior with matching source text](images/attack.png)

The local Enterprise ATT&CK 18.1 index contains 691 active techniques and sub-techniques. Explicit identifiers are labeled **Referenced**. The [28 English-language rules](../backend/app/triage/extract.py) cover selected behaviors including phishing, execution, persistence, credential access, discovery, lateral movement, collection, exfiltration and impact. Incomplete or ambiguous accounts may have no supported mapping. Technique IDs inside URL paths are ignored. The first supported match per technique is retained. Negation filtering is conservative. Always check the source statement. A shared domain alone never assigns a technique.

Stages follow the order of the source text. Verify the timeline separately. Use **Navigator JSON** to export mappings for a ticket or the filtered queue. The layer counts matching records. Control coverage requires a separate assessment.

The index is derived from [MITRE Enterprise ATT&CK 18.1](https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack-18.1.json). See the [copyright and license](../backend/app/triage/ATTACK-LICENSE.txt). Rebuild from a reviewed local STIX bundle with `python backend/scripts/build_attack_index.py /path/to/enterprise-attack-18.1.json`. The index contains labels, tactics, the release version and the source checksum.

## Decide, review and export

| Role | Triage permissions |
|---|---|
| Administrator | Manage membership and non-admin roles, submit and review, authorize eligible lookups |
| SOC analyst | Submit, investigate and record a disposition |
| Threat hunter | Submit, investigate, escalate and review reports. Incident closure and reopening require an analyst or administrator. |
| Viewer | Inspect permitted records and export without changing them |

A role controls allowed actions. Membership controls visibility of shared records and eligibility for opt-in provider requests. A private record stays private even from other signed-in users. Sign in again after any role change to refresh the interface. The server rechecks access on each request.

**Activity** retains the actor, revision, action and reason. Submissions, enrichments, local evidence updates and skill changes include an assessment snapshot. A stale revision is rejected. Completed reviews require reopening before another decision. **Review metrics** counts current analyst outcomes. Exported JSON omits the original body, but can contain indicator values and notes. CSV exports the filtered queue. **Print / PDF** prints the selected panel. Select Evidence first to include all expanded rows.

Organization skills start off. The [example JSON file](demo-skill.json) can be imported on a built-in sample. Match conditions require a reference, priority, change string and all listed indicators. The switch records a contextual suggestion for that demo. It cannot override the score, execute instructions or close an incident.

See [deployment and validation](VALIDATION.md) before enabling any network access.
