# Djn Phantom

Djn Phantom is a CTF operations console for Kali Linux. It manages challenges
from the first file or target IP address through to the final writeup, in one
local application with a web interface and a command-line interface sharing
the same core.

The application is fully local: no account, no cloud service, no telemetry.
It is open source under the MIT licence.

## Features (v1.2.0)

- **Challenge workspace** — challenges with category, points, flag format
  (regular expression), status and target; notes, an automatic timeline,
  a flag vault with duplicate detection, and a loot store for usernames,
  passwords, hashes, keys and tokens. Stored in a local SQLite database.
- **Magic Triage** — real file type from magic bytes (including APK/DOCX/JAR
  subtyping), MD5/SHA-1/SHA-256, entropy, interesting strings, URLs, e-mail
  addresses, IP addresses, possible flags, embedded file signatures with
  offsets, a suggested category and recommended next steps.
- **Crypto Lab** — automatic chained decoding (Base64, Base32, Hex, ROT13,
  Caesar, URL, reversed) showing every layer; hash identification with
  hashcat/john command suggestions; single-byte XOR brute force with ranked
  results; an RSA assistant (factoring via trial division and Pollard rho,
  given p/q or d, small-exponent root); a JWT decoder with a security
  checklist.
- **Target Workspace (Hack The Box style)** — enter an IP address or
  hostname and receive a staged reconnaissance plan plus per-port service
  playbooks (FTP, SSH, DNS, SMTP, SMB, LDAP, Kerberos, HTTP/HTTPS, databases,
  WinRM, Redis and more), each with a formal checklist and ready-to-copy
  commands. Includes a reverse-shell one-liner generator.
- **Web Lab** — formal checklists for reconnaissance, SQL injection, XSS,
  SSTI, XXE, SSRF, LFI, IDOR/BOLA, file upload, JWT/sessions, API security,
  and authentication/business logic; an ffuf command generator for directory,
  extension, virtual-host and parameter discovery.
- **APK Autopsy** — static analysis of an Android package end to end: archive
  inventory, DEX files, native libraries and architectures, signing files,
  framework detection (Flutter, React Native, Unity, Xamarin, Cordova,
  native), binary `AndroidManifest.xml` (AXML) parsing for package,
  permissions, SDK levels and exported components, string extraction from DEX
  and resources, URLs and embedded-secret candidates, security findings, and
  an exportable Markdown report with optional secret redaction.
- **Kali tool inventory** — detects installed tools (nmap, ffuf, sqlmap,
  jadx, apktool, and others) and shows the `apt` command for missing ones.
- **Writeup generation** — a Markdown writeup assembled from the challenge,
  its notes, timeline, loot and flags, with optional redaction.
- **Web interface** — a formal, dark, left-to-right English interface served
  locally, covering every module above.

- **CTFd integration** — configure a base URL and access token (stored
  encrypted in the vault), import challenges (de-duplicated by CTFd id),
  fetch the scoreboard, and submit flags with the attempt recorded locally.
- **Competition mode** — end-time countdown, points available, and a
  priority queue ranked by points, status and age.
- **Challenge packs** — export/import a complete challenge (data, notes,
  timeline, fingerprints, optionally flags and loot) as one JSON file,
  optionally encrypted with a passphrase. Import rejects path-like names.
- **Safe terminal** — allowlisted tools only, explicit confirmation, no
  shell, timeout and output cap, file-writing flags blocked, sessions
  recorded in the challenge timeline with flag detection in the output.
  Ctrl+K opens a command palette searching modules, tools, checklists
  and playbooks.
- **Hex Lab** — hex dump, byte editing to a copy, binary diff with
  differing ranges and hashes, and an entropy profile with a text chart.
- **Hash cracking manager** — persistent john/hashcat job queue in SQLite
  (pending/running/done/failed), hashes encrypted at rest, execution
  through the safe gate, cracked passwords extracted into the loot store.
- **Sandboxed execution** — bubblewrap/firejail command construction with
  no network for unknown files, clear warnings, and refusal to run as
  root without double confirmation.
- **Seen-this-before memory** — similarity search across past challenges
  by category, tags, note keywords and file fingerprints, with writeup links.
- **Advanced playbooks** — Linux/Windows privilege escalation, pivoting
  (ligolo-ng/chisel/proxychains), Active Directory and ADCS, wireless,
  cloud and containers, forensics/stego, and reverse/pwn checklists with
  copy-ready commands.
- **OOB callback listener** — local HTTP listener under a random path for
  blind lab vulnerabilities, with payload templates and recorded hits.
  Binds to 127.0.0.1 by default; other binds require explicit opt-in.

- **Team LAN mode** — passphrase-authenticated, encrypted synchronisation
  of challenge status, notes, presence and per-challenge locks over a
  trusted local network, with last-writer-wins merging and a conflict
  log. Binds to 127.0.0.1 by default; network binding requires explicit
  opt-in and shows a warning.
- **Training mode** — twelve built-in graded challenges (encoding,
  crypto, web, forensics, logic) with flags verified by SHA-256 hash,
  XP, badges, a skill tree and a deterministic daily challenge.
- **Dynamic APK lab** — detection of adb, Frida, objection, apktool,
  zipalign, apksigner and jadx; install/logcat/Frida templates (SSL
  pinning and root-detection bypass, cryptography hooks), a repack,
  align and sign plan using the user's own key, manifest patching and a
  network security config generator. Emulator or owned device only.
- **HTTP lab** — a confirmed request repeater with recorded history,
  response comparison and HAR import. Cloud metadata addresses are
  blocked by default; size and time are capped.
- **OSINT module** — Google dork and username-link generators, domain
  reference links (certificate transparency, Wayback), explicit DNS
  resolution, and EXIF GPS extraction with a map link. Nothing is
  fetched from third-party services automatically.
- **Hint ladder** — graduated hints that never reveal the flag, from an
  OpenAI-compatible provider configured with the user's own key (stored
  encrypted) or an offline rule-based ladder. Challenge context is sent
  only with explicit consent.
- **Signed plugins** — declared permissions, HMAC-SHA256 or Ed25519
  signature verification before every load, and isolated subprocess
  execution with a timeout and output cap. A signed example plugin is
  included via the CLI.
- **Network map** — nmap XML import rendered as an SVG diagram of hosts
  and open services, with structured JSON export.
- **Solver recipes** — ordered operation chains (decode layers, XOR,
  reverse, hex, ROT, flag and regex extraction) with a step-by-step
  trace, saved locally and shared as JSON.
- **Beginner and professional modes** — interface density and guidance
  toggle, a formal glossary and guided steps for the core modules.

- **Specialist agent panel with critic** — five specialists (web, Active
  Directory, forensics, crypto, APK) review a challenge in parallel
  through the user's own OpenAI-compatible provider (key stored
  encrypted), and a critic classifies every finding as confirmed, lead
  or false-positive with a stated reason. Without a key, an offline
  rule-based panel answers. Agents propose only; nothing is executed,
  and challenge context is reviewed only with explicit consent.
- **Drag-and-drop recipe editor** — add operations from a palette, drag
  steps to reorder, edit arguments inline, remove steps, run with a
  trace and save. The JSON view stays in sync and the CLI is unchanged.
  Recipe operations also include Vigenere, Atbash and Morse decoding.
- **Attack graph** — an interactive SVG of target, services, findings,
  credentials, flags and pivots built from the challenge record (and an
  optional nmap XML import), with secret values masked and JSON/SVG
  export. Nodes are clickable for detail.
- **Credential reuse matrix** — discovered credentials tried against the
  challenge target's SSH, FTP, SMB, WinRM and HTTP services under
  explicit confirmation, a hard attempt cap (50), a minimum delay and
  an account-lockout warning. Display commands are masked, passwords
  are never stored in attempt records, results are recorded, and
  successes are linked into the attack graph. Username generation from
  real names and target-specific password mutations are included.
- **APK deep lab** — emulator/device orchestration plans (list, start,
  wait, install, launch, screenshot, UI dump, bounded logcat),
  uiautomator hierarchy parsing with suggested taps, logcat and
  Frida memory-string analysis, a memory-scan Frida script, and
  application-data extraction plans via `run-as`. Every device step
  requires confirmation through the safe gate.


- **Stego lab** — built-in PNG/BMP least-significant-bit extraction across
  channel orders and bit orders with channel statistics, and WAV analysis
  with waveform peaks, a spectrogram (data and SVG), DTMF detection and
  basic Morse audio decoding. steghide/zsteg/exiftool detection and
  copy-ready commands.
- **Advanced forensics** — Volatility 3, YARA, capa and FLOSS tool
  detection, copy-ready commands and structured output parsers; indicator
  extraction (URLs, domains, IPs, e-mail, hashes, flags, paths); and a
  unified timeline from text logs and CSV exports including EVTX.
- **Firmware lab** — signature scanning (SquashFS, JFFS2, UBI/UBIFS,
  CramFS, ext, uImage, TRX, ELF architecture, device tree), in-memory
  tar/zip filesystem inventory with interesting paths, extraction plans,
  QEMU emulation plans per architecture, and UART/JTAG notes.
- **Advanced crypto** — RSA Wiener, Hastad broadcast, batch-GCD common
  factor and Franklin-Reiter related-message attacks; a local AES-128
  padding-oracle laboratory with a working attack, ECB cut-and-paste and
  CBC bit-flipping laboratories; and MD5/SHA-1 length extension with
  pure-Python compression-state continuation.
- **MITRE ATT&CK and CWE mapping** — Web Lab checklists, advanced
  playbooks and free-text findings mapped to ATT&CK techniques and CWE
  weaknesses with formal remediation and severity guidance, in the
  interface, the CLI and generated writeups.
- **Flashcards** — SM-2 spaced repetition with due-card review sessions,
  generation from challenge notes, a seeded technique deck, and JSON
  export/import. Progress is stored locally.
- **Snippet library** — personal searchable, tagged snippets with
  `{{variable}}` rendering and JSON export/import. Single allowlisted
  commands may run through the safe gate after confirmation; pipelines
  and other languages remain copy-ready.
- **OCR** — tesseract detection and confirmed execution through the safe
  gate on an uploaded image, extracting text, flags, URLs and e-mail
  addresses, with graceful degradation and the install command when
  tesseract is absent.
- **Shodan and Censys** — host and search lookups only on explicit
  confirmed request, with API keys stored encrypted in the vault,
  normalised results, and keys redacted from every output and error.


- **PCAP analyzer** — built-in PCAP/PCAPNG dissection (Ethernet, IP, TCP,
  UDP, DNS, HTTP, TLS SNI) with conversations, protocol statistics,
  endpoints, URLs, plaintext credentials, flags, transferred files and a
  Markdown summary. Captures are analysed in memory.
- **Reverse lab** — built-in ELF and PE analysis: sections, imports,
  exports, symbols, protections (NX, PIE, RELRO, canary, ASLR, CFG),
  strings with offsets, function-fingerprint comparison, and detection
  plus copy-ready templates for objdump, radare2 and Ghidra.
- **Pwn lab** — pwntools-compatible cyclic patterns and offset lookup,
  a basic ROP gadget finder, bad-character-aware XOR shellcode encoding,
  a format-string leak/write helper, and a libc leak calculator.
- **Web crawler** — confirmed, same-origin, depth- and page-limited
  crawling with link, script, JavaScript-endpoint, parameter and form
  extraction; authenticated versus anonymous comparison; and offline
  OpenAPI/Swagger and GraphQL introspection analysis with checklists.
  Cloud metadata hosts are blocked.
- **Password lab** — strength and policy analysis with crack-time
  estimates, deterministic mutations, hashcat rules, username generation
  from real names, and seeded Markov candidate generation.
- **Crypto extra** — MT19937 state cloning from 624 outputs, LCG
  recovery (including unknown modulus), a small-subgroup ECC laboratory,
  and timing-sample analysis with effect-size statistics.
- **Cloud and container audit** — fully offline static audit of
  Dockerfiles, Kubernetes YAML, Terraform and AWS policy JSON, with
  severity, evidence (secrets masked) and remediation for every finding.
- **IPA autopsy** — static iOS package analysis: Info.plist,
  entitlements and provisioning, URL schemes, frameworks, basic Mach-O
  parsing, URLs, embedded-secret candidates, findings and an exportable
  Markdown report with optional redaction.
- **Professional report builder** — a self-contained printable HTML
  report (print to PDF from the browser) with an executive summary, an
  SVG severity chart, a findings table, an evidence appendix and
  MITRE ATT&CK/CWE mapping. Secrets and flags are redacted by default.
- **Global search and encrypted backup** — search across challenges,
  notes, masked loot, snippets and flashcards; a passphrase-encrypted
  full backup with integrity verification and restore (stored provider
  secrets are excluded); and documented keyboard shortcuts
  (Ctrl+K palette, Ctrl+Shift+F search, Ctrl+/ shortcut help).

Generated commands are presented for copying. Execution happens only
through the safe gate, after explicit confirmation, and never through a
shell.

## Requirements

- Python 3.10 or newer (standard library only for the core).
- Optional: `python3-cryptography` on Kali for AES-256-GCM encryption at
  rest. Without it, a documented standard-library construction is used
  (see Security). The application works either way and reports which
  backend is active.
- Optional: `androguard` for deeper APK analysis in future versions; the
  built-in APK parser does not require it.

## Installation on Kali Linux

From a source checkout:

```bash
git clone <repository-url> djn-phantom
cd djn-phantom
./install.sh --with-deps     # installs to /usr/local and python3-cryptography via apt
djn-phantom --help
```

Without system installation:

```bash
python3 phantom.py --help
python3 phantom.py serve
```

Debian package:

```bash
./build-deb.sh
sudo apt install ./dist/djn-phantom_1.2.0_all.deb
```

## Usage

Web interface (binds to 127.0.0.1 only; open the printed session link):

```bash
djn-phantom serve --port 8765
```

Command line:

```bash
djn-phantom challenge add "Lame" --category web --points 20 --target 10.10.10.3 --flag-format 'HTB\{[^}]+\}'
djn-phantom challenge list
djn-phantom challenge note 1 "SMB null session confirmed."
djn-phantom challenge flag 1 'HTB{example}'
djn-phantom challenge writeup 1 --out writeup.md

djn-phantom triage challenge.png
djn-phantom decode 'ZmxhZ3tkZW1vfQ=='
djn-phantom hash-id 5d41402abc4b2a76b9719d911017c592
djn-phantom xor 2b2a3d3a2f
djn-phantom jwt eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.
djn-phantom rsa --n 3233 --e 17 --c 2790
djn-phantom target 10.10.10.3 --ports 21,22,80,445
djn-phantom web --only sqli
djn-phantom ffuf http://10.10.10.3
djn-phantom apk app.apk --report apk-report.md
djn-phantom tools
djn-phantom integrity

# v0.2.0
djn-phantom ctfd config https://ctf.example.org <access-token>
djn-phantom ctfd import --details
djn-phantom ctfd scoreboard
djn-phantom competition set "Example CTF" 2026-12-14T20:00:00+02:00
djn-phantom competition summary
djn-phantom pack export 1 --out challenge.phantom-pack.json --flags --passphrase 'choose one'
djn-phantom pack import challenge.phantom-pack.json --passphrase 'choose one'
djn-phantom run --confirm --challenge-id 1 -- nmap -sV 10.10.10.3
djn-phantom sandbox ./unknown.bin --confirm
djn-phantom hex dump challenge.bin
djn-phantom hex diff a.bin b.bin
djn-phantom crack add 5d41402abc4b2a76b9719d911017c592 --tool john --format raw-md5
djn-phantom crack list
djn-phantom crack run 1 --confirm
djn-phantom similar --query "jwt auth"
djn-phantom playbook linux_privesc
djn-phantom oob

# v0.3.0
djn-phantom team serve --passphrase 'team passphrase' --host 0.0.0.0 --allow-remote
djn-phantom team sync http://192.168.1.10:8899 --passphrase 'team passphrase' --member operator-1
djn-phantom training list
djn-phantom training daily
djn-phantom training submit enc-1 'phantom{...}'
djn-phantom apk-dynamic tools
djn-phantom apk-dynamic templates --apk app.apk --package com.example.app
djn-phantom apk-dynamic repack-plan --apk app.apk
djn-phantom http send http://10.10.10.3/ --confirm
djn-phantom http history
djn-phantom http har capture.har
djn-phantom osint dorks example.org
djn-phantom osint username phantom_user
djn-phantom osint exif photo.jpg
djn-phantom hint config --api-key <your-key> --model gpt-4o-mini
djn-phantom hint get --category web --level 2
djn-phantom plugin example ./plugins/flag-extractor --key 'signing key'
djn-phantom plugin verify ./plugins/flag-extractor --key 'signing key'
djn-phantom plugin run ./plugins/flag-extractor --key 'signing key' --confirm
djn-phantom netmap scan.xml --svg network.svg
djn-phantom recipe run '[{"op":"reverse"},{"op":"hex_decode"}]' d75637
djn-phantom recipe save peel '[{"op":"base64_decode"},{"op":"extract_flags"}]'
djn-phantom guide glossary
djn-phantom guide mode pro

# v1.0.0
djn-phantom agents list
djn-phantom agents run --challenge-id 1 --consent
djn-phantom agents run --challenge-id 1 --specialists web,ad --consent
djn-phantom graph 1 --svg attack-graph.svg --json-out attack-graph.json
djn-phantom graph 1 --xml scan.xml --svg attack-graph.svg
djn-phantom cred-reuse plan 1 --services ssh,smb,winrm,http
djn-phantom cred-reuse run 1 --services smb,http --confirm --delay 2
djn-phantom cred-reuse attempts 1
djn-phantom cred-reuse generate --names "John Smith" --words "phantom,acme"
djn-phantom apk-deep plan --apk app.apk --package com.example.app
djn-phantom apk-deep data-plan --package com.example.app
djn-phantom apk-deep memory-script --package com.example.app
djn-phantom apk-deep devices devices.txt
djn-phantom apk-deep ui window_dump.xml
djn-phantom apk-deep logcat logcat.txt --package com.example.app
djn-phantom apk-deep run --confirm -- adb devices
```

# v1.1.0
djn-phantom stego challenge.png
djn-phantom stego tones.wav --svg spectrogram.svg
djn-phantom forensics tools
djn-phantom forensics parse volatility vol-output.txt
djn-phantom forensics timeline auth.log events.csv --markdown
djn-phantom forensics iocs report.txt
djn-phantom firmware router.bin --arch mipsel
djn-phantom crypto-adv wiener --n <n> --e <e> --c <c>
djn-phantom crypto-adv hastad --e 3 <n1>:<c1>,<n2>:<c2>,<n3>:<c3>
djn-phantom crypto-adv common-factor <n1>,<n2>,<n3>
djn-phantom crypto-adv padding-oracle
djn-phantom crypto-adv ecb-lab
djn-phantom crypto-adv cbc-lab
djn-phantom crypto-adv length-extension --algo md5 --hash <hex> --original-len 20 --append '&admin=1'
djn-phantom mapping finding "SQL injection in the login form"
djn-phantom mapping checklist sqli
djn-phantom mapping playbook linux_privesc
djn-phantom flashcards seed
djn-phantom flashcards due
djn-phantom flashcards review 1 5
djn-phantom snippets seed
djn-phantom snippets search nmap
djn-phantom snippets run nmap-staged --vars '{"target":"10.10.10.3"}' --confirm
djn-phantom ocr screenshot.png --confirm
djn-phantom intel config shodan <api-key>
djn-phantom intel shodan-host 10.10.10.3 --confirm
djn-phantom intel censys-host 10.10.10.3 --confirm

# v1.2.0
djn-phantom pcap capture.pcap --markdown
djn-phantom reverse analyze ./challenge --templates
djn-phantom reverse tools
djn-phantom pwn cyclic 200
djn-phantom pwn cyclic-find 0x61616162
djn-phantom pwn rop ./challenge
djn-phantom pwn libc 0x7ffff7a2d000 puts
djn-phantom crawler crawl http://10.10.10.3/ --confirm --depth 2 --pages 30
djn-phantom crawler openapi openapi.json
djn-phantom crawler graphql introspection.json
djn-phantom password analyze 'correct horse battery staple'
djn-phantom password mutate acme,phantom --limit 200
djn-phantom password usernames "John Smith,Jane Doe"
djn-phantom crypto-extra mt outputs.txt --count 10
djn-phantom crypto-extra lcg 12345,67890,111213
djn-phantom crypto-extra ecc --secret 12345
djn-phantom cloud-audit Dockerfile deployment.yaml main.tf policy.json
djn-phantom ipa app.ipa --report ipa-report.md
djn-phantom report --challenge-id 1 --out report.html
djn-phantom search "jwt auth"
djn-phantom backup export --out phantom-backup.bin --passphrase 'choose one'
djn-phantom backup import phantom-backup.bin --passphrase 'choose one'
djn-phantom backup shortcuts

Data is stored in `~/.local/share/djn-phantom/phantom.db` by default
(override with `--db` or the `DJN_PHANTOM_DB` environment variable).

## Security model

- **Encryption at rest.** Flags, loot values and other secrets are encrypted
  before storage. With the `cryptography` library installed this is
  AES-256-GCM. Without it, the fallback is a standard-library construction:
  PBKDF2/HMAC key derivation, an HMAC-CTR keystream, and encrypt-then-MAC
  with HMAC-SHA256 and constant-time verification. Plain text is never
  stored for these fields; duplicate-flag detection uses a SHA-256 hash.
- **Key management.** Set `DJN_PHANTOM_PASSPHRASE` to derive the key from a
  passphrase via PBKDF2-HMAC-SHA256 (600,000 iterations, per-database salt).
  Otherwise a random device key is generated at
  `~/.local/share/djn-phantom/device.key`. The data directory is mode 700;
  the database and key files are mode 600.
- **Local interface.** The web server binds to 127.0.0.1 only, rejects
  non-local Host headers, requires a random per-run session token
  (HttpOnly, SameSite=Strict cookie), and requires a CSRF header on
  state-changing requests.
- **Uploads.** Files are analysed in memory and never written to disk,
  which removes path-traversal risk from crafted filenames or archive
  entries. Request bodies are limited to 64 MB.
- **Confirmed execution only.** Commands run solely through the safe gate:
  an allowlist of tools, explicit confirmation, direct argv execution
  without a shell, a timeout, an output cap, and file-writing flags
  blocked. Targets are validated as IP addresses or hostnames; shell
  metacharacters are rejected. Unknown files can be run under
  bubblewrap/firejail with no network; running as root requires double
  confirmation.
- **CTFd token.** Stored encrypted in the vault, sent only to the
  configured CTFd base URL as an Authorization header.
- **OOB listener.** Binds to 127.0.0.1 under a random path by default;
  binding elsewhere requires explicit opt-in and shows a warning.
- **Team LAN.** Payloads are encrypted with a passphrase-derived key and
  HMAC-signed; unauthenticated or tampered payloads are rejected. The
  passphrase is the perimeter on a shared network, so use a strong one.
- **HTTP lab and AI hints.** Requests and provider calls happen only
  after explicit confirmation or consent; cloud metadata addresses are
  blocked by default and the AI key is stored encrypted.
- **Plugins.** Signature verification precedes every load, permissions
  are limited to reading input and producing output, and execution is
  isolated with a minimal environment, timeout and output cap.
- **Agent panel.** Challenge context is reviewed only with explicit
  consent, loot values are masked before any provider call, flags are
  scrubbed from model output, and agents cannot execute anything:
  every proposed action returns to the operator for approval.
- **Credential reuse.** Confirmation, a hard cap of 50 attempts, a
  minimum one-second delay, one success per service, masked display
  commands, and attempt records that never contain the password.
- **APK deep lab.** Device steps are adb/Frida/objection argv lists run
  only after confirmation through the safe gate; emulator launch and
  other non-allowlisted binaries remain templates.
- **OCR and snippets.** tesseract and snippet commands run only through
  the safe gate after confirmation; snippet pipelines and non-allowlisted
  tools are refused execution and remain copy-ready.
- **Shodan and Censys.** Lookups happen only on explicit confirmed
  request. Keys are stored encrypted, sent only to the provider API,
  and redacted from results and errors.
- **Crawler, PCAP, IPA and cloud audit.** The crawler runs only after
  explicit confirmation, stays on the entered origin, caps depth, pages
  and response size, and blocks cloud metadata hosts. Captures, binaries,
  IPA packages and configuration files are analysed in memory or read
  locally; the cloud audit is fully offline and masks secrets in evidence.
- **Global search and backup.** Search results mask loot values. Backups
  are passphrase-encrypted with integrity verification; stored provider
  secrets are excluded from backups and must be re-entered after restore.
- **Integrity.** `djn-phantom integrity --write` records SHA-256 hashes of
  the application files in a manifest; `djn-phantom integrity` and server
  startup verify them and warn on modification.

### Honest limits

Djn Phantom is open source; its code is readable by design and no attempt is
made to hide it. Encryption at rest protects flags and loot if the database
file is copied, but it cannot protect data while the application is running
on a compromised machine, and a device key stored beside the database only
raises the cost of offline access — a passphrase is stronger. No tool is
completely resistant to reverse engineering or to an attacker with local
access; the goal is to protect the operator's data and raise the cost of
misuse. Use the generated commands only against systems you are authorised
to test, such as CTF and training platforms.

## Development

```bash
python3 -m unittest discover -s tests -v
```

The test suite covers the encrypted store, vault, integrity manifest,
triage, crypto lab, target playbooks, APK autopsy (including a synthetic
binary AXML manifest), the web API (authentication, CSRF, uploads), the
CLI, and the v0.2.0 modules: CTFd against a local mock server,
competition mode, challenge packs (plain, encrypted, traversal
rejection), the safe runner and sandbox construction, hex lab, the
cracking queue with a fake runner, similarity memory, advanced
playbooks, the OOB listener, and the v0.3.0 modules: team LAN
synchronisation between two local instances, training progression, the
dynamic APK lab templates, the HTTP repeater against a local mock
target, OSINT generators and EXIF GPS parsing, the hint ladder against
a mock provider, signed plugin verification and tamper rejection, the
network map, solver recipes, and interface modes, and the v1.0.0
modules: the specialist agent panel and critic against a mock
provider and offline, the attack graph (structure, masking, SVG), the
credential-reuse matrix with a fake runner (confirmation, rate
limiting, recording, graph linkage), deeper APK automation parsers
(adb devices, uiautomator, logcat, memory strings) and the device-step
gate, the drag-and-drop recipe editor surface, and server
authentication (401 unauthenticated, 200 with the session), and the
v1.1.0 modules: PNG/BMP LSB extraction and WAV spectrogram/DTMF/Morse
on synthesised media, forensics output parsers and timeline building,
firmware signature scanning and archive inventory, advanced RSA
attacks (Wiener, Hastad, common factor, Franklin-Reiter), the padding
oracle/ECB/CBC laboratories, MD5/SHA-1 length extension verified
against hashlib, MITRE/CWE mapping coverage, SM-2 flashcards, the
snippet library execution rules, OCR graceful degradation with a mock
runner, Shodan/Censys against mock transports with secret-redaction
checks, v1.1.0 server/CLI integration, and the v1.2.0 modules: PCAP and
PCAPNG dissection on synthesised captures, ELF/PE parsing on constructed
binaries, cyclic/ROP/shellcode/format-string/libc helpers, the crawler
against mock targets with OpenAPI and GraphQL analysis, password and
Markov generation, MT19937 cloning verified against Python's random
module, LCG recovery, the ECC small-subgroup laboratory, timing
statistics, offline cloud/container audit rules, IPA autopsy on a
synthesised package, the printable report builder, global search with
loot masking, encrypted backup export/restore with tamper rejection,
and v1.2.0 server/CLI integration.

## Blueprint audit (v1.2.0)

`BLUEPRINT.md` was reviewed item by item for this release. The core
blueprint is complete: challenge workspace, magic triage, crypto lab,
web lab, forensics/reverse/pwn guidance, Kali arsenal, hint ladder,
writeups, competition mode, encrypted flag vault, CTFd, terminal and
Ctrl+K, hex lab, hash-cracking manager, sandboxed execution,
seen-this-before memory, challenge packs, team LAN, HTTP lab, APK
static autopsy and dynamic/deep labs, OSINT, network and attack
graphs, training mode, drag-and-drop solver recipes, AI hints and the
specialist agent panel with critic, signed plugins, beginner/pro
modes, HTB target workflow with service playbooks, credential reuse,
privilege-escalation and pivoting playbooks, exploit lookup guidance,
advanced web/AD/wireless/cloud/forensics checklists, and the OOB
listener.

Decisions that supersede the original blueprint text: the interface
is fully English and formal (not Arabic-first), the core is Python
with a local web interface (not Rust/Tauri), distribution is a Debian
package and source (no AppImage), and the code is open source with
protection focused on data and the local interface rather than code
hiding.

Enhancements beyond the blueprint delivered in v1.2.0: a built-in
PCAP/PCAPNG analyzer, ELF/PE reverse lab, pwn lab, confirmed web
crawler with OpenAPI/GraphQL analysis, password lab, MT19937/LCG/ECC/
timing laboratories, offline cloud and container audit, IPA autopsy, a
printable professional report builder, global search, encrypted full
backup and restore, and keyboard shortcuts. Delivered in v1.1.0: dedicated
steganography (LSB, spectrogram, DTMF, Morse), advanced forensics
(Volatility/YARA/capa/FLOSS parsers, unified timeline, IOC extraction),
a firmware laboratory (signatures, archive inventory, QEMU plans,
UART/JTAG notes), advanced cryptography (Wiener, Hastad, batch GCD,
Franklin-Reiter, padding-oracle/ECB/CBC laboratories, length
extension), MITRE ATT&CK/CWE mapping in the interface, CLI and
writeups, SM-2 flashcards, a personal snippet library, OCR via
tesseract, and Shodan/Censys integration with encrypted keys.

Honest remainder: APK automation stops at confirmed device steps
rather than unattended exploration, and some external tools
(Volatility, YARA, capa, FLOSS, steghide, tesseract, QEMU) are
detected and templated rather than bundled; the built-in analysers
work without them and degrade gracefully. Field verification on a
real Kali installation remains the operator's final check.

## Licence

MIT. See `LICENSE`.
