# Djn Phantom

My CTF workspace for Kali. I got tired of challenge files, notes,
flags and half-finished writeups scattered across folders and
terminals, so I built one local tool that keeps a challenge together
from the first file to the final writeup.

It runs on your machine only. No account, no cloud, no telemetry.
There's a web interface and a CLI, both on the same core, so I can
click around or script things depending on my mood.

## What I actually use it for

- Keeping challenges organised: category, points, target, notes,
  timeline, and an encrypted vault for flags and loot.
- Triage on unknown files: real type, hashes, entropy, strings,
  embedded signatures, possible flags, and a sensible next step.
- Target work: a staged recon plan and per-port playbooks instead
  of staring at nmap output wondering what to try next.
- Web stuff: checklists, ffuf commands, a crawler that stays on the
  target, OpenAPI/GraphQL poking, an HTTP repeater.
- APK and IPA autopsy, ELF/PE reverse lab, pwn helpers, hex diffing.
- Crypto labs: chained decoding, hash ID, XOR brute force, RSA
  attacks, JWT, padding oracle, MT19937 cloning, that sort of thing.
- PCAP analysis, stego (LSB, spectrogram, DTMF, Morse), forensics
  parsers for Volatility/YARA/capa/FLOSS output.
- Competition mode with a countdown, CTFd import, team sync over
  the local network, and a training mode for practice.
- Writeups and a printable HTML report when the challenge is done.

Commands it suggests are shown for copying. Anything that actually
runs goes through a confirmation gate, from an allowlist, without a
shell, and each tool only accepts its documented read and scan
flags; unknown flags are rejected. Be clear about what that gate is:
a guard against mistakes, not a sandbox. A confirmed command still
runs with your own privileges and can read local files and use the
network, and the confirmation is a checkbox in the same page, so it
protects against accidents, not against a compromised page. Review
every command before you confirm it, and use the sandbox helper for
unknown files.

## Install

Needs Python 3.10+. The core is standard library only, which was a
deliberate choice so it just works on a fresh Kali.

```bash
git clone https://github.com/Ziad-Dev187/djn-phantom.git
cd djn-phantom
./install.sh --with-deps
djn-phantom serve
```

Open the local link it prints. No install needed if you prefer:
`python3 phantom.py serve`. There's also a `.deb` you can build with
`./build-deb.sh`.

Optional tools like nmap, ffuf, jadx, apktool, Volatility and
tesseract are used when they're present. The built-in analysers work
without them.

## A few commands

```bash
djn-phantom challenge add "Lame" --category web --points 20 --target 10.10.10.3
djn-phantom triage challenge.png
djn-phantom decode 'ZmxhZ3tkZW1vfQ=='
djn-phantom target 10.10.10.3 --ports 21,22,80,445
djn-phantom apk app.apk --report apk-report.md
djn-phantom pcap capture.pcap --markdown
djn-phantom challenge writeup 1 --out writeup.md
djn-phantom --help
```

Data lives in `~/.local/share/djn-phantom/phantom.db` unless you
point `--db` or `DJN_PHANTOM_DB` somewhere else.

## Security notes

Flags, loot and provider keys are encrypted before they're stored
(AES-256-GCM when `python3-cryptography` is installed, otherwise a
standard-library construction). The web UI binds to 127.0.0.1 with a
random session token per run. Network actions and third-party
lookups only happen when you explicitly ask. Secrets are masked in
search, reports and backups.

Honest limit: encryption at rest protects the database file if it's
copied. It does not protect a machine that's already compromised
while the tool is running. Only point this at systems you're allowed
to test: CTFs, labs, your own boxes.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

No test talks to a real external service.

## Licence

Source-available under the Djn License: free for personal and
educational use, commercial use and resale need my written
permission first. See `LICENSE`.

<!-- build -->​‌​​​‌​​​‌‌​‌​‌​​‌‌​‌‌‌​​​‌​​​​​​‌​‌​​​​​‌‌​‌​​​​‌‌​​​​‌​‌‌​‌‌‌​​‌‌‌​‌​​​‌‌​‌‌‌‌​‌‌​‌‌​‌​​‌​​​​​​‌‌​‌‌‌‌​‌‌‌​​‌​​‌‌​‌​​‌​‌‌​​‌‌‌​‌‌​‌​​‌​‌‌​‌‌‌​​‌‌​​​​‌​‌‌​‌‌​​​​‌​​​​​​‌‌​​​​‌​‌‌‌​‌​‌​‌‌‌​‌​​​‌‌​‌​​​​‌‌​‌‌‌‌​‌‌‌​​‌​​​‌‌‌​‌​​​‌​​​​​​‌​‌‌​‌​​‌‌​‌​​‌​‌‌​​​​‌​‌‌​​‌​​​​‌​​​​​​‌​​​‌​‌​‌‌​‌‌​​​‌‌​​​‌​​‌‌​​​​‌​‌‌​​‌​​​‌‌‌​​‌​​‌‌​​​​‌​‌‌‌​​‌‌​‌‌​‌​​​​‌‌​‌​​‌​‌‌​‌‌‌​​‌‌​‌​​‌​​‌​‌‌​​​​‌​​​​​​‌‌​​​‌‌​‌‌‌​​‌​​‌‌​​‌​‌​‌‌​​​​‌​‌‌‌​‌​​​‌‌​​‌​‌​‌‌​​‌​​​​‌​​​​​​​‌‌​​‌​​​‌‌​​​​​​‌‌​​‌​​​‌‌​‌‌​​​‌​‌‌​‌​​‌‌​​​​​​‌‌​​​‌​​‌​‌‌​​​​‌​​​​​​‌‌‌​‌​‌​‌‌‌​​​​​‌‌​‌‌​​​‌‌​‌‌‌‌​‌‌​​​​‌​‌‌​​‌​​​‌‌​​‌​‌​‌‌​​‌​​​​‌​​​​​​​‌‌​​‌​​​‌‌​​​​​​‌‌​​‌​​​‌‌​‌‌​​​‌​‌‌​‌​​‌‌​​​‌​​‌‌​​‌​​​‌​‌‌​‌​​‌‌​​​‌​​‌‌​​‌‌
