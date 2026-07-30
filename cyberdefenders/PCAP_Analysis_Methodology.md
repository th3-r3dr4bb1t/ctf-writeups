# PCAP Analysis From Scratch — General Methodology for Incident Reports

This is deliberately not organized by attack type (SQLi, XXE, credential theft, etc.) — the whole point is a sequence that works *before* you know what category you're dealing with. Every lab you've done so far told you the answer's shape in the scenario text. A cold PCAP doesn't. This doc is ordered as: (1) triage/scoping, (2) hypothesis-building, (3) technique-specific deep dives *only once you have a lead*, (4) what an incident report actually needs beyond just the technical findings.

---

## Phase 0 — Before you open a single packet

- **Note the capture's start/end time and total duration** (`Statistics → Capture File Properties`). Every timestamp you extract later needs to be understood relative to this window — and if the capture doesn't span the full incident, that's itself a finding ("visibility gap: capture begins after initial compromise" is a legitimate, honest limitation to state in a report).
- **Note total packet count and file size.** A few thousand packets vs. millions changes your approach — small captures can be read almost packet-by-packet; large ones require filtering-first discipline or you'll drown.
- **Ask what triggered this capture existing at all** — an IDS alert, a resource-usage spike, a user report? This context (usually given in a real incident, sometimes absent in a CTF) tells you what kind of anomaly to expect (a spike in DB queries points you toward SQLi before you've seen one packet; a spike in outbound traffic points you toward exfiltration or C2).

---

## Phase 1 — Establish scope: who's on this network, and what's normal

This phase exists to answer one question: **out of everything in this capture, what's the small subset worth actually reading?** You are never going to manually inspect every packet in a real capture; the entire discipline is narrowing fast without narrowing wrong.

### 1a. Statistics → Endpoints
- Every IP that appears, with packet/byte counts. Look for:
  - **Volume outliers** — one IP sending or receiving vastly more than others, in either direction. (High volume from an internal server responding to normal traffic is expected; high volume from one external IP hitting many different internal hosts, or one internal host suddenly talking to an unfamiliar external IP, is not.)
  - **External IPs that shouldn't be there** — if this is meant to be an internal-only capture, any public/external-range IP present at all is worth explaining.
  - **Count of distinct IPs.** Few (2-5) means you can reason about each one directly. Many means you need Conversations/Protocol Hierarchy to narrow further before going host-by-host.

### 1b. Statistics → Conversations
- Same idea as Endpoints but pair-wise: *which* two hosts are talking, not just who's active overall.
- **Look at port breadth per source IP.** One source touching many distinct destination ports on one target = scanning behavior. One source touching one port across many destination IPs = could be a worm, a scan sweep, or lateral movement.
- **Look at packet-count asymmetry within a conversation.** A normal client-server HTTP conversation has a rough back-and-forth rhythm. A source sending thousands of near-identical small requests with minimal variation is very likely automated tooling (brute-force, directory enumeration, injection fuzzing) — this is the same volume-based reasoning you used to spot Responder/gobuster/sqlmap-style traffic in every lab so far, just generalized: **you don't need to already suspect a specific tool to notice "this doesn't look like a human."**

### 1c. Statistics → Protocol Hierarchy
- Tells you what *kind* of traffic dominates before you commit to a specific filter strategy.
- Heavy HTTP/HTTPS → web application attack surface (your SQLi/XXE/upload playbook applies).
- Heavy SMB/NTLM → credential theft, lateral movement, PsExec-style playbook applies.
- Unexpected protocols present at all (raw TCP on odd ports, DNS volume spikes, ICMP floods) → each is its own investigative branch (DNS tunneling, C2 beaconing, network scanning/DoS) that doesn't map onto anything you've practiced yet — flag it rather than force-fitting it into a familiar pattern.
- **A protocol being present in tiny volume can matter more than one dominating by volume** — e.g., a single unexpected outbound connection to a rare port, sitting inside overwhelmingly normal HTTP traffic, is often exactly the C2 callback or exfiltration channel worth chasing, and Protocol Hierarchy's percentage view can bury it. Don't only look at what's biggest; also scan for what's *present but shouldn't be*.

### 1d. At this point, you should be able to state (even if tentatively):
- Who the likely attacker IP(s) is/are, and why (volume anomaly, port-scan pattern, external-with-no-business-reason, or unexpected protocol usage).
- Who the likely victim/target host(s) is/are.
- What broad category of attack this looks like (web app exploitation, credential/lateral movement, something else entirely).

If you can't state any of this yet, that's a signal to go back to 1a-1c with different sort orders (sort Conversations by bytes, then by packets, then by duration) rather than diving into packet-level reading prematurely.

---

## Phase 2 — Build a timeline skeleton, then fill it in

**Why timeline-first, not filter-first, once you have a suspect IP:** the very first thing you should do once you have a candidate attacker IP is find the *earliest* packet involving that IP, before you go looking for "the interesting stuff." This matters for two reasons: (1) it establishes whether this capture shows the actual start of the incident or picks up mid-attack (a real scoping question a report needs to answer), and (2) attacker behavior escalates in a fairly predictable order (recon → initial test/canary → real exploitation → post-exploitation), so knowing where you are in that sequence tells you what to expect next.

1. `ip.addr == <suspect IP>` with no other filters, sorted by frame number/time ascending. Read the first handful of packets in full. What's the very first thing this IP does on the network?
2. From there, work forward chronologically rather than jumping straight to whatever looks most dramatic. You will genuinely miss context (a canary/test payload before the real one, a failed attempt before a successful one, a reconnaissance phase before exploitation) if you jump straight to "the interesting packet."
3. Keep a running list as you go: `frame # | timestamp | src → dst | what happened | why it matters`. This literal table becomes the backbone of your report's timeline section later — don't reconstruct it from memory afterward.

---

## Phase 3 — Reconnaissance indicators (check even if you suspect the attack skipped straight to exploitation)

- **Port scanning:** `tcp.flags.syn==1 && tcp.flags.ack==0` (SYN-only, requests) vs `tcp.flags.syn==1 && tcp.flags.ack==1` (SYN-ACK, actual open-port confirmations from the target). Compare what was *attempted* against what was *actually open* — these are different questions and both matter for a report (attempted-but-closed ports show attacker intent/target surface even where nothing succeeded).
- **Directory/endpoint enumeration:** `http.user_agent` as a column, scanned for non-browser strings (gobuster, dirbuster, wfuzz, sqlmap, nikto, curl/python-requests defaults left unmodified, or simply *absent* User-Agent — legitimate browsers always send one, its total absence is itself a flag). Cross-reference with response-code patterns: a burst of 404s followed by a handful of 200/302/403 responses in a short window is the classic brute-force-fuzzing signature regardless of what specific tool produced it.
- **Credential/service enumeration:** repeated authentication attempts against the same service in a short window (failed logins, repeated NTLM/Kerberos handshakes, repeated SMB tree connects) — the volume and timing pattern (many attempts, short intervals, sequential-looking usernames or predictable password patterns) distinguishes automated brute-forcing from a human occasionally mistyping their own password.

---

## Phase 4 — Identify the actual exploitation vector (this is where technique-specific knowledge kicks in — but only after Phases 1-3 point you here)

Once you have a timeline and know roughly *when* something anomalous happened, narrow to that window and ask what protocol/layer it's happening at:

- **Web application layer (HTTP):** look for SQL keywords, script tags, XML DOCTYPE declarations, path traversal sequences (`../`), command-injection metacharacters (`;`, `|`, backticks) in URL parameters or POST bodies. `http contains "select"` / `http contains "script"` / `http contains "../"` etc. as targeted starting filters once you suspect web-layer exploitation specifically (don't run all of these blind on every capture — use Phase 1-3's findings to decide which is worth checking first).
- **Authentication/credential layer (SMB/NTLM/Kerberos):** look for NTLM Challenge/Response exchanges, cleartext Basic Auth headers, unexpected cross-host credential reuse (an account authenticating from a host it doesn't normally use — you need some baseline of "normal" to spot this, which a real incident usually has via existing logs/asset inventory, and a CTF usually hands you via the scenario).
- **File transfer / payload delivery:** `File → Export Objects` (HTTP, SMB, or other protocols as relevant) to reassemble any files transferred during the suspicious window — executables, scripts, archives. Check file signatures/magic bytes against claimed extensions (a `.war` or `.php` file that's actually a ZIP or contains embedded shell code is a mismatch worth flagging, same as the Tomcat lab's WAR-disguised-as-something-else check).

---

## Phase 5 — Confirm impact: did it actually work, and what did it touch?

This is the step easiest to skip and most important for a report — **an attempted exploit and a successful one are different findings with different severity**, and conflating them overstates or understates the incident.

- **Response codes matter as much as request content.** A SQLi/XXE/upload attempt that returns a 403/500/generic-error is a *blocked or failed attempt*; one returning 200 with the injected data actually reflected back, or a 302 redirect confirming successful auth, is *confirmed compromise*. Don't report every suspicious-looking request as equally severe.
- **Trace what data left the server, if anything.** Look at response body sizes (an unusually large response to what should be a small query result is a strong data-exfiltration signal) and any content that shouldn't be in an HTTP response (config file contents, database rows, credential material).
- **Check for post-exploitation follow-through, not just the initial exploit.** Did the attacker's session continue past the initial breach (further authenticated requests, additional file uploads, a reverse-shell callback actually connecting)? A vulnerability being exploited once and a full compromise with sustained access are different severities.

---

## Phase 6 — Look specifically for persistence and lateral movement (don't assume single-host, single-session)

- **Reverse/bind shell indicators:** unusual outbound connections from a server to an external IP on a port that doesn't match the protocol running over it (plaintext bash traffic on port 443, for instance) — check payload content, not just the port number, since attackers deliberately pick "normal-looking" ports for callback channels.
- **Scheduled/repeating connection patterns:** a callback that repeats at regular intervals (beaconing) suggests a scheduled task/cron job rather than a one-off interactive session — worth checking even in a single PCAP if the capture duration is long enough to show repetition.
- **Any sign of the compromised host reaching out to *other* internal hosts it doesn't normally talk to** — this is lateral movement, and it means your "victim" list from Phase 1 may need to expand. Don't assume the incident is contained to the first compromised host you found.

---

## Phase 7 — External enrichment (OSINT, done last, not first)

- **Geolocation/WHOIS on any external attacker IP** — gives geographic/ISP context, useful for a targeted-vs-opportunistic assessment (traffic from a region with no business relationship to the org is a red flag worth stating), but **always caveat this**: it identifies the IP block's registered routing, not a confirmed physical attacker, since proxies/VPNs/compromised relay hosts are common.
- **Check the IP/domain/file hash against threat-intel sources** (VirusTotal, AbuseIPDB, etc., where available) if this is a real investigation rather than a closed-lab CTF — a real report benefits from noting whether this indicator has known prior malicious history.

---

## What the incident report itself needs, beyond the technical findings above

A technically correct set of answers (which is all a CTF ever asks for) is not the same as a complete incident report. A report additionally needs:

1. **Executive summary** — plain-language, non-technical: what happened, what was the impact, is it contained. Written for someone who will never open Wireshark.
2. **Scope statement** — what this capture does and does not cover (time window, hosts included, any visibility gaps you noted in Phase 0). Be explicit about what you *can't* confirm from this evidence alone, rather than implying completeness you don't have.
3. **Full timeline** — the table you built in Phase 2, cleaned up, with each entry tied to evidence (frame numbers, filters used) so someone else could reproduce your findings.
4. **Root cause, not just mechanism** — "SQL injection succeeded" is the mechanism; "the search endpoint uses string-concatenated queries instead of parameterized statements" is the root cause. A report that stops at mechanism produces remediation that treats symptoms (as flagged in the BookWorld walkthrough's Q8 credential question — "enforce stronger passwords" misses that defaults were never rotated). Always push one level past "what happened" to "what structural gap allowed it."
5. **Confirmed impact vs. attempted-but-failed activity, kept clearly separate** — sourced from Phase 5. Don't let a long list of failed injection attempts inflate the apparent severity of what's actually one successful data extraction.
6. **Indicators of Compromise (IOCs)** — attacker IP(s), any malicious filenames/hashes, specific payload signatures, compromised account names/hostnames — organized as a discrete, scannable list separate from the narrative, since this is what other defenders will actually search their own logs for.
7. **Remediation mapped to each stage of the chain, not just one blanket fix** — every walkthrough you've done has shown that a multi-stage attack usually has multiple independently-sufficient chokepoints where a single control would have broken the chain (network segmentation, input validation, credential hygiene, egress filtering, least privilege). List them per-stage, since a real defender needs to prioritize which one to fix first based on cost/effort, not just see "patch the vulnerability" as a single line item.
8. **Explicit statement of confidence/limitations** — where your conclusion is directly evidenced by packet content (certain) versus inferred from behavioral patterns (likely) versus your best guess given incomplete visibility (uncertain/flagged as a gap). This is the single biggest difference between a lab answer and a real report: a real incident report that overstates certainty is actively harmful, because it drives remediation decisions and possibly legal/disclosure obligations.

---

## Filter Cheat Sheet (consolidated, by phase)

### Phase 1 — Scoping / who's on the network
| Goal | Filter / location |
|---|---|
| All hosts, by volume | `Statistics → Endpoints` |
| Host pairs, by volume/duration | `Statistics → Conversations` |
| Protocol breakdown | `Statistics → Protocol Hierarchy` |
| Capture time window | `Statistics → Capture File Properties` |
| All traffic to/from one host | `ip.addr == <ip>` |
| Traffic *from* one host only | `ip.src == <ip>` |
| Traffic *to* one host only | `ip.dst == <ip>` |

### Phase 3 — Reconnaissance / scanning
| Goal | Filter |
|---|---|
| SYN packets (scan attempts) | `tcp.flags.syn==1 && tcp.flags.ack==0` |
| SYN-ACK (confirmed open ports) | `tcp.flags.syn==1 && tcp.flags.ack==1` |
| RST packets (closed ports / half-open scan teardown) | `tcp.flags.reset==1` |
| Low window size (SYN-scan tell, tool-dependent) | `tcp.window_size <= 1024` |
| ICMP port-unreachable (closed UDP ports) | `icmp.type==3 && icmp.code==3` |
| Non-standard/scripted User-Agents | Apply `http.user_agent` as a column, scan visually, or `http.user_agent contains "gobuster"` / `"sqlmap"` / `"nikto"` / `"curl"` / `"python-requests"` once you suspect a specific tool |
| Missing User-Agent entirely | `http.request && !http.user_agent` |
| Burst of 404s (enumeration signature) | `http.response.code == 404`, then eyeball timing/frequency |

### Phase 4 — Web application exploitation
| Goal | Filter |
|---|---|
| All HTTP requests | `http.request` |
| All POST (data submission) | `http.request.method == "POST"` |
| Requests to a specific script type | `http contains ".php"` (swap extension as needed) |
| SQL keywords in request | `http contains "SELECT"` / `"UNION"` / `"OR 1=1"` / `"--"` |
| XSS-shaped payloads | `http contains "script"` (narrow further with `and http.request.method == POST` once confirmed) |
| XXE / XML payloads | `http contains "DOCTYPE"` or `http contains "ENTITY"` |
| Path traversal | `http contains "../"` or `http.request.uri contains "etc/passwd"` |
| Basic Auth credentials (auto-decoded) | `http.authorization` |
| Cookie/session tracking | `http.cookie` |
| Narrow to one attacker + one endpoint | `ip.src==<attacker> and http.request.uri contains "<path>"` |

### Phase 4/6 — Credential theft & lateral movement (SMB/NTLM)
| Goal | Filter |
|---|---|
| LLMNR broadcast queries | `llmnr` |
| NBT-NS queries | `nbns` |
| NTLM challenge (server → client, has target hostname) | `ntlmssp.challenge.target_name` |
| NTLM authenticate (client → server, has username) | `ntlmssp.auth.username` |
| SMB1 Negotiate Protocol (session start) | `smb.cmd == 0x72` |
| SMB2 Negotiate Protocol (session start) | `smb2.cmd == 0x00` |
| All SMB2 traffic to a host | `ip.dst==<ip> and smb2` |
| SMB2 file create/write (payload drop) | look for `SMB2 Create Request` in an `smb2` filtered view, or `File → Export Objects → SMB` |
| MySQL login attempts | `mysql.login_request` |

### Phase 5/6 — Payload extraction & persistence
| Goal | Filter / tool |
|---|---|
| Pull all transferred files by protocol | `File → Export Objects → HTTP` / `SMB` / etc. |
| Follow a full request/response | Right-click packet → `Follow → HTTP Stream` / `TCP Stream` |
| Frames within a specific range (bound a burst of activity) | `frame.number > X and frame.number < Y` |
| Outbound connection on a suspicious port | `tcp.port == 443 and ip.src==<internal server>` then inspect payload — port alone doesn't confirm protocol |
| Decode URL-encoded payloads | Paste into CyberChef → `URL Decode` (not a Wireshark filter, but the standard next step once you've isolated the raw string) |

### General-purpose combinators worth remembering
- `and` / `&&` and `or` / `||` both work in Wireshark's display filter syntax — pick one and stay consistent within a session so you don't misread your own filters later.
- `contains` is a loose/substring match — use it when you're not sure of exact casing, encoding, or formatting (e.g., you don't yet know if a path is `/etc/passwd` or `../../etc/passwd`). `==` is exact-match — use it once you know the precise value you're isolating (e.g., a confirmed IP or port).
- Right-click any field in the packet detail pane → **Apply as Column** — turns a value you'd otherwise have to open each packet to see into something scannable across the whole packet list. Use this liberally (User-Agent, source port, response code) instead of opening packets one by one.
- Right-click any field → **Apply as Filter → Selected** — lets Wireshark build the exact filter syntax for you from a field you've found once, rather than hand-typing it from memory.

---

## The one habit worth building from all of this

Every lab you've done handed you the category up front. The actual transferable skill is Phases 0-3 — the part where you don't yet know what you're looking for and have to let traffic *volume and shape* (not content) tell you where to look. If you want to test whether you've actually internalized this rather than just pattern-matched the labs, try analyzing a capture without reading the scenario description first, and see if Phases 1-3 alone get you to the right suspect IP and rough attack category before you ever filter for a specific keyword.
