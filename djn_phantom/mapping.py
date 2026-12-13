"""MITRE ATT&CK and CWE mapping for Djn Phantom checklists and findings.

Formal reference data linking every Web Lab checklist key (see
``target.WEB_CHECKLISTS``), every advanced playbook key (see
``playbooks.ADVANCED_PLAYBOOKS``), and common finding keywords to MITRE
ATT&CK techniques, CWE weaknesses, remediation guidance, and severity
guidance. All functions return fresh copies so callers may annotate the
results without mutating the shared reference data.
"""
from __future__ import annotations

import copy


def _mitre(technique_id: str, name: str, tactic: str) -> dict:
    return {"id": technique_id, "name": name, "tactic": tactic}


def _cwe(cwe_id: str, name: str) -> dict:
    return {"id": cwe_id, "name": name}


def _entry(key: str, title: str, mitre: list[dict], cwe: list[dict],
           remediation: str, severity: str,
           keywords: list[str] | None = None) -> dict:
    entry = {"key": key, "title": title, "mitre": mitre, "cwe": cwe,
             "remediation": remediation, "severity_guidance": severity}
    if keywords is not None:
        entry["keywords"] = keywords
    return entry


_EXPLOIT_PUBLIC = _mitre("T1190", "Exploit Public-Facing Application",
                         "Initial Access")
_VALID_ACCOUNTS = _mitre("T1078", "Valid Accounts", "Persistence")
_NO_DIRECT = _mitre("N/A", "No direct MITRE ATT&CK Enterprise technique; "
                           "platform-specific weakness", "Initial Access")

CHECKLIST_MAPPINGS: dict[str, dict] = {
    "recon": _entry(
        "recon", "Web reconnaissance",
        [_mitre("T1595", "Active Scanning", "Reconnaissance"),
         _mitre("T1592", "Gather Victim Host Information", "Reconnaissance")],
        [_cwe("CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"),
         _cwe("CWE-548", "Exposure of Information Through Directory Listing")],
        "Remove exposed version-control, environment, backup, and source-map "
        "files from the web root; disable directory listing; minimise banner "
        "and version disclosure; and review robots.txt and error pages for "
        "information that assists an attacker.",
        "Informational to Low on its own; raise severity when exposed files "
        "contain credentials, source code, or internal network detail."),
    "sqli": _entry(
        "sqli", "SQL injection",
        [_EXPLOIT_PUBLIC,
         _mitre("T1005", "Data from Local System", "Collection")],
        [_cwe("CWE-89", "Improper Neutralization of Special Elements used in "
                         "an SQL Command ('SQL Injection')")],
        "Use parameterised queries or prepared statements for every database "
        "access, apply least-privilege database accounts, validate input "
        "types server-side, and never concatenate user input into SQL.",
        "High to Critical: data disclosure or modification is typical; "
        "Critical when authentication bypass, file write, or command "
        "execution is achievable."),
    "xss": _entry(
        "xss", "Cross-site scripting (XSS)",
        [_mitre("T1189", "Drive-by Compromise", "Initial Access"),
         _mitre("T1059.007", "Command and Scripting Interpreter: JavaScript",
                "Execution")],
        [_cwe("CWE-79", "Improper Neutralization of Input During Web Page "
                         "Generation ('Cross-site Scripting')")],
        "Apply context-appropriate output encoding, avoid unsafe DOM sinks "
        "such as innerHTML with untrusted data, deploy a restrictive "
        "Content-Security-Policy, and mark session cookies HttpOnly.",
        "Medium for reflected XSS requiring interaction; High for stored XSS "
        "or XSS in an administrative context."),
    "ssti": _entry(
        "ssti", "Server-side template injection (SSTI)",
        [_EXPLOIT_PUBLIC,
         _mitre("T1059", "Command and Scripting Interpreter", "Execution")],
        [_cwe("CWE-1336", "Improper Neutralization of Special Elements Used "
                           "in a Template Engine"),
         _cwe("CWE-94", "Improper Control of Generation of Code ('Code Injection')")],
        "Never render user input as a template; pass user data only as "
        "template variables, use a sandboxed or logic-less template engine, "
        "and keep the engine updated.",
        "High to Critical: sandbox escape commonly leads to remote code "
        "execution."),
    "xxe": _entry(
        "xxe", "XML external entities (XXE)",
        [_EXPLOIT_PUBLIC,
         _mitre("T1005", "Data from Local System", "Collection")],
        [_cwe("CWE-611", "Improper Restriction of XML External Entity Reference")],
        "Disable DTDs and external entities in every XML parser, prefer "
        "simpler data formats such as JSON, and validate uploaded documents "
        "(including SVG and office formats) before parsing.",
        "High: local file disclosure and internal network requests are "
        "typical; Critical if credentials or cloud metadata are exposed."),
    "ssrf": _entry(
        "ssrf", "Server-side request forgery (SSRF)",
        [_EXPLOIT_PUBLIC,
         _mitre("T1090", "Proxy", "Command and Control")],
        [_cwe("CWE-918", "Server-Side Request Forgery (SSRF)")],
        "Allowlist permitted destinations by scheme, host, and port; resolve "
        "and validate addresses against private ranges after DNS lookup; "
        "disable redirects to unvalidated locations; and require IMDSv2 or "
        "equivalent metadata protection in cloud environments.",
        "High: internal service and cloud metadata access are typical; "
        "Critical when cloud credentials can be retrieved."),
    "lfi": _entry(
        "lfi", "Local file inclusion / path traversal",
        [_mitre("T1005", "Data from Local System", "Collection"),
         _mitre("T1083", "File and Directory Discovery", "Discovery")],
        [_cwe("CWE-22", "Improper Limitation of a Pathname to a Restricted "
                         "Directory ('Path Traversal')"),
         _cwe("CWE-73", "External Control of File Name or Path")],
        "Map user selections to server-side identifiers instead of file "
        "paths, canonicalise and verify resolved paths remain inside the "
        "intended directory, and run the application with least-privilege "
        "file access.",
        "High: configuration and credential disclosure are typical; Critical "
        "when inclusion escalates to code execution."),
    "idor": _entry(
        "idor", "IDOR / BOLA",
        [_VALID_ACCOUNTS,
         _mitre("T1005", "Data from Local System", "Collection")],
        [_cwe("CWE-639", "Authorization Bypass Through User-Controlled Key"),
         _cwe("CWE-862", "Missing Authorization")],
        "Enforce object-level authorization on the server for every request, "
        "scope queries to the authenticated principal, and test horizontal "
        "and vertical access with at least two accounts.",
        "Medium to High depending on the sensitivity and volume of records "
        "reachable; High when personal, financial, or administrative data "
        "is exposed."),
    "upload": _entry(
        "upload", "File upload",
        [_EXPLOIT_PUBLIC,
         _mitre("T1105", "Ingress Tool Transfer", "Command and Control")],
        [_cwe("CWE-434", "Unrestricted Upload of File with Dangerous Type")],
        "Allowlist file types by content inspection, rename uploads "
        "server-side, store them outside the web root or in non-executable "
        "storage, serve them with safe content types, and scan archives "
        "for path traversal during extraction.",
        "High to Critical: Critical when an uploaded file can be executed "
        "as code; High for stored XSS or XXE via crafted documents."),
    "jwt": _entry(
        "jwt", "JWT and sessions",
        [_mitre("T1550.001", "Use Alternate Authentication Material: "
                             "Application Access Token", "Defense Evasion"),
         _VALID_ACCOUNTS],
        [_cwe("CWE-347", "Improper Verification of Cryptographic Signature"),
         _cwe("CWE-287", "Improper Authentication")],
        "Verify signatures with an explicit algorithm allowlist, reject "
        "unsigned tokens, use strong random HMAC secrets or asymmetric keys "
        "with strict key selection, enforce expiry, and set HttpOnly, "
        "Secure, and SameSite on session cookies.",
        "High: token forgery typically yields account takeover or privilege "
        "escalation."),
    "api": _entry(
        "api", "API security",
        [_EXPLOIT_PUBLIC, _VALID_ACCOUNTS],
        [_cwe("CWE-862", "Missing Authorization"),
         _cwe("CWE-770", "Allocation of Resources Without Limits or Throttling"),
         _cwe("CWE-915", "Improperly Controlled Modification of Dynamically-"
                          "Determined Object Attributes")],
        "Authenticate and authorise every endpoint and object, bind only "
        "allowlisted fields on create and update, apply rate limiting and "
        "lockout, disable introspection and schema exposure in production, "
        "and retire legacy API versions.",
        "Medium to High depending on the function exposed; High for "
        "function-level authorization failures affecting administrative "
        "operations."),
    "auth": _entry(
        "auth", "Authentication and business logic",
        [_mitre("T1110", "Brute Force", "Credential Access"),
         _VALID_ACCOUNTS],
        [_cwe("CWE-287", "Improper Authentication"),
         _cwe("CWE-307", "Improper Restriction of Excessive Authentication Attempts"),
         _cwe("CWE-640", "Weak Password Recovery Mechanism for Forgotten Password")],
        "Enforce rate limiting and lockout, use unpredictable single-use "
        "reset tokens bound to the account, avoid Host-header dependence in "
        "reset links, require re-authentication for sensitive actions, and "
        "validate business rules such as price and quantity server-side.",
        "High for authentication bypass or account takeover; Medium for "
        "enumeration or business-logic abuse with limited financial impact."),
}

PLAYBOOK_MAPPINGS: dict[str, dict] = {
    "linux_privesc": _entry(
        "linux_privesc", "Linux privilege escalation",
        [_mitre("T1068", "Exploitation for Privilege Escalation",
                "Privilege Escalation"),
         _mitre("T1548", "Abuse Elevation Control Mechanism",
                "Privilege Escalation")],
        [_cwe("CWE-269", "Improper Privilege Management"),
         _cwe("CWE-250", "Execution with Unnecessary Privileges")],
        "Remove unnecessary SUID/SGID bits and file capabilities, restrict "
        "sudo rules to specific commands, patch the kernel and sudo, secure "
        "cron and service definitions, and store credentials in a managed "
        "secrets store rather than the file system.",
        "High: local privilege escalation to root compromises the host."),
    "windows_privesc": _entry(
        "windows_privesc", "Windows privilege escalation",
        [_mitre("T1068", "Exploitation for Privilege Escalation",
                "Privilege Escalation"),
         _mitre("T1134", "Access Token Manipulation", "Privilege Escalation")],
        [_cwe("CWE-269", "Improper Privilege Management"),
         _cwe("CWE-276", "Incorrect Default Permissions")],
        "Apply least-privilege service accounts, correct service and "
        "registry permissions, quote service paths, disable "
        "AlwaysInstallElevated, remove stored credentials, and patch "
        "regularly.",
        "High: escalation to SYSTEM or administrator compromises the host."),
    "pivoting": _entry(
        "pivoting", "Pivoting and tunnelling",
        [_mitre("T1090", "Proxy", "Command and Control"),
         _mitre("T1021", "Remote Services", "Lateral Movement")],
        [_cwe("CWE-284", "Improper Access Control"),
         _cwe("CWE-918", "Server-Side Request Forgery (SSRF)")],
        "Segment internal networks, restrict egress and inter-host traffic "
        "to required flows, monitor for tunnelling tools and anomalous "
        "SOCKS or port-forward activity, and require authentication for "
        "administrative services.",
        "Medium as a technique; severity follows the value of the internal "
        "systems reached."),
    "active_directory": _entry(
        "active_directory", "Active Directory (advanced)",
        [_mitre("T1558", "Steal or Forge Kerberos Tickets", "Credential Access"),
         _mitre("T1087.002", "Account Discovery: Domain Account", "Discovery"),
         _mitre("T1003.006", "OS Credential Dumping: DCSync", "Credential Access")],
        [_cwe("CWE-287", "Improper Authentication"),
         _cwe("CWE-522", "Insufficiently Protected Credentials")],
        "Use long random passwords for service accounts (gMSA where "
        "possible), disable Kerberos pre-authentication exemptions, audit "
        "ACLs and delegation, tier administrative access, and monitor for "
        "replication and ticket anomalies.",
        "Critical when a path to Domain Admin exists; High for roastable "
        "privileged service accounts."),
    "adcs": _entry(
        "adcs", "AD Certificate Services (ADCS)",
        [_mitre("T1649", "Steal or Forge Authentication Certificates",
                "Credential Access")],
        [_cwe("CWE-295", "Improper Certificate Validation"),
         _cwe("CWE-347", "Improper Verification of Cryptographic Signature")],
        "Restrict enrolment rights on certificate templates, remove "
        "enrollee-supplied subject options where not required, require "
        "manager approval or authorised signatures for sensitive templates, "
        "disable HTTP enrolment endpoints or protect them with EPA/HTTPS, "
        "and audit issued certificates.",
        "Critical: template abuse commonly yields domain compromise."),
    "wireless": _entry(
        "wireless", "Wireless",
        [_mitre("T1040", "Network Sniffing", "Credential Access"),
         _mitre("T1557", "Adversary-in-the-Middle", "Credential Access")],
        [_cwe("CWE-327", "Use of a Broken or Risky Cryptographic Algorithm"),
         _cwe("CWE-319", "Cleartext Transmission of Sensitive Information")],
        "Use WPA3 or WPA2-Enterprise with strong passphrases, disable WPS, "
        "segment guest and corporate networks, and monitor for rogue "
        "access points.",
        "Medium to High depending on the network reached and the strength "
        "of the passphrase."),
    "cloud_containers": _entry(
        "cloud_containers", "Cloud and containers",
        [_mitre("T1611", "Escape to Host", "Privilege Escalation"),
         _mitre("T1078.004", "Valid Accounts: Cloud Accounts", "Persistence"),
         _mitre("T1610", "Deploy Container", "Defense Evasion")],
        [_cwe("CWE-250", "Execution with Unnecessary Privileges"),
         _cwe("CWE-798", "Use of Hard-coded Credentials")],
        "Run containers unprivileged without host mounts or sockets, "
        "require IMDSv2, scope IAM roles to least privilege, keep secrets "
        "out of images and environment variables, and restrict Kubernetes "
        "service-account permissions.",
        "High to Critical: host escape or cloud credential theft can "
        "compromise the wider environment."),
    "forensics_stego": _entry(
        "forensics_stego", "Forensics and steganography",
        [_mitre("T1005", "Data from Local System", "Collection"),
         _mitre("T1027", "Obfuscated Files or Information", "Defense Evasion")],
        [_cwe("CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor")],
        "Hash and preserve evidence before analysis, work on copies, strip "
        "metadata from published files, and record indicators of compromise "
        "with a defensible timeline.",
        "Informational as an investigative activity; severity follows the "
        "data or compromise identified."),
    "reverse_pwn": _entry(
        "reverse_pwn", "Reverse engineering and pwn",
        [_mitre("T1203", "Exploitation for Client Execution", "Execution"),
         _mitre("T1059", "Command and Scripting Interpreter", "Execution")],
        [_cwe("CWE-120", "Buffer Copy without Checking Size of Input"),
         _cwe("CWE-787", "Out-of-bounds Write")],
        "Use memory-safe languages or bounds-checked APIs, enable stack "
        "canaries, PIE, NX, and full RELRO, fuzz parsers, and ship updates "
        "through a signed channel.",
        "High to Critical depending on reachability and the privileges of "
        "the vulnerable process."),
}

# Canonical finding mappings. Keywords are matched case-insensitively as
# substrings; longer, more specific keywords take precedence when ordering.
FINDING_MAPPINGS: dict[str, dict] = {
    "sql_injection": _entry(
        "sql_injection", "SQL injection",
        [_EXPLOIT_PUBLIC],
        [_cwe("CWE-89", "Improper Neutralization of Special Elements used in "
                         "an SQL Command ('SQL Injection')")],
        CHECKLIST_MAPPINGS["sqli"]["remediation"],
        CHECKLIST_MAPPINGS["sqli"]["severity_guidance"],
        ["sql injection", "sqli", "union select", "blind sql"]),
    "xss": _entry(
        "xss", "Cross-site scripting (XSS)",
        CHECKLIST_MAPPINGS["xss"]["mitre"], CHECKLIST_MAPPINGS["xss"]["cwe"],
        CHECKLIST_MAPPINGS["xss"]["remediation"],
        CHECKLIST_MAPPINGS["xss"]["severity_guidance"],
        ["cross-site scripting", "cross site scripting", "xss",
         "stored script", "dom xss"]),
    "ssrf": _entry(
        "ssrf", "Server-side request forgery (SSRF)",
        CHECKLIST_MAPPINGS["ssrf"]["mitre"], CHECKLIST_MAPPINGS["ssrf"]["cwe"],
        CHECKLIST_MAPPINGS["ssrf"]["remediation"],
        CHECKLIST_MAPPINGS["ssrf"]["severity_guidance"],
        ["server-side request forgery", "server side request forgery", "ssrf"]),
    "lfi": _entry(
        "lfi", "Local file inclusion / path traversal",
        CHECKLIST_MAPPINGS["lfi"]["mitre"], CHECKLIST_MAPPINGS["lfi"]["cwe"],
        CHECKLIST_MAPPINGS["lfi"]["remediation"],
        CHECKLIST_MAPPINGS["lfi"]["severity_guidance"],
        ["local file inclusion", "path traversal", "directory traversal",
         "lfi", "rfi", "remote file inclusion"]),
    "rce": _entry(
        "rce", "Remote code / command execution",
        [_EXPLOIT_PUBLIC,
         _mitre("T1059", "Command and Scripting Interpreter", "Execution")],
        [_cwe("CWE-78", "Improper Neutralization of Special Elements used in "
                         "an OS Command ('OS Command Injection')"),
         _cwe("CWE-94", "Improper Control of Generation of Code ('Code Injection')")],
        "Avoid shell invocation with user input; use argument-array APIs "
        "with allowlisted values, run with least privilege, and sandbox "
        "untrusted processing.",
        "Critical in most contexts: arbitrary code execution on the server.",
        ["remote code execution", "command injection", "code execution",
         "rce", "arbitrary command"]),
    "privesc": _entry(
        "privesc", "Privilege escalation",
        PLAYBOOK_MAPPINGS["linux_privesc"]["mitre"],
        PLAYBOOK_MAPPINGS["linux_privesc"]["cwe"],
        "Apply least privilege, correct file, service, and sudo "
        "permissions, remove unnecessary elevation mechanisms, and patch "
        "kernel and privilege-boundary components.",
        "High: escalation to root, SYSTEM, or administrator compromises "
        "the host.",
        ["privilege escalation", "privesc", "sudo abuse", "suid"]),
    "credential": _entry(
        "credential", "Credential exposure / weak credentials",
        [_mitre("T1552", "Unsecured Credentials", "Credential Access"),
         _mitre("T1110", "Brute Force", "Credential Access")],
        [_cwe("CWE-522", "Insufficiently Protected Credentials"),
         _cwe("CWE-256", "Plaintext Storage of a Password")],
        "Store passwords with a modern adaptive hash (Argon2id or bcrypt), "
        "keep secrets in a managed vault, rotate exposed credentials, "
        "enforce MFA, and apply rate limiting and lockout.",
        "High when usable credentials are exposed; Critical for privileged "
        "or reused credentials.",
        ["credential", "plaintext password", "weak password",
         "default password", "password disclosure"]),
    "kerberoast": _entry(
        "kerberoast", "Kerberoasting",
        [_mitre("T1558.003", "Steal or Forge Kerberos Tickets: Kerberoasting",
                "Credential Access")],
        [_cwe("CWE-522", "Insufficiently Protected Credentials"),
         _cwe("CWE-327", "Use of a Broken or Risky Cryptographic Algorithm")],
        "Use long random passwords or gMSA for service accounts, prefer "
        "AES Kerberos encryption, remove unnecessary SPNs, and monitor for "
        "anomalous service-ticket requests.",
        "High when a privileged service account is roastable; Medium "
        "otherwise.",
        ["kerberoast", "as-rep roast", "asrep roast"]),
    "smb": _entry(
        "smb", "SMB exposure / relay",
        [_mitre("T1021.002", "Remote Services: SMB/Windows Admin Shares",
                "Lateral Movement"),
         _mitre("T1557.001", "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning "
                             "and SMB Relay", "Credential Access")],
        [_cwe("CWE-284", "Improper Access Control"),
         _cwe("CWE-319", "Cleartext Transmission of Sensitive Information")],
        "Require SMB signing, disable SMBv1 and anonymous/null sessions, "
        "restrict share permissions, and segment file services from "
        "untrusted networks.",
        "High when relay or unauthenticated share access reaches sensitive "
        "data or administrative shares.",
        ["smb relay", "smb signing", "null session", "smb"]),
    "jwt": _entry(
        "jwt", "JWT weakness",
        CHECKLIST_MAPPINGS["jwt"]["mitre"], CHECKLIST_MAPPINGS["jwt"]["cwe"],
        CHECKLIST_MAPPINGS["jwt"]["remediation"],
        CHECKLIST_MAPPINGS["jwt"]["severity_guidance"],
        ["jwt", "json web token", "alg=none", "weak hmac secret"]),
    "upload": _entry(
        "upload", "Unrestricted file upload",
        CHECKLIST_MAPPINGS["upload"]["mitre"],
        CHECKLIST_MAPPINGS["upload"]["cwe"],
        CHECKLIST_MAPPINGS["upload"]["remediation"],
        CHECKLIST_MAPPINGS["upload"]["severity_guidance"],
        ["file upload", "unrestricted upload", "webshell upload", "upload"]),
    "deserialization": _entry(
        "deserialization", "Insecure deserialization",
        [_EXPLOIT_PUBLIC,
         _mitre("T1059", "Command and Scripting Interpreter", "Execution")],
        [_cwe("CWE-502", "Deserialization of Untrusted Data")],
        "Do not deserialize untrusted data with native object serializers; "
        "use signed, schema-validated data formats such as JSON with "
        "explicit field allowlists.",
        "High to Critical: gadget chains commonly yield remote code "
        "execution.",
        ["deserialization", "unserialize", "pickle", "java deserialization"]),
    "xxe": _entry(
        "xxe", "XML external entities (XXE)",
        CHECKLIST_MAPPINGS["xxe"]["mitre"], CHECKLIST_MAPPINGS["xxe"]["cwe"],
        CHECKLIST_MAPPINGS["xxe"]["remediation"],
        CHECKLIST_MAPPINGS["xxe"]["severity_guidance"],
        ["xml external entit", "xxe"]),
    "ssti": _entry(
        "ssti", "Server-side template injection (SSTI)",
        CHECKLIST_MAPPINGS["ssti"]["mitre"], CHECKLIST_MAPPINGS["ssti"]["cwe"],
        CHECKLIST_MAPPINGS["ssti"]["remediation"],
        CHECKLIST_MAPPINGS["ssti"]["severity_guidance"],
        ["template injection", "ssti"]),
    "idor": _entry(
        "idor", "IDOR / BOLA",
        CHECKLIST_MAPPINGS["idor"]["mitre"], CHECKLIST_MAPPINGS["idor"]["cwe"],
        CHECKLIST_MAPPINGS["idor"]["remediation"],
        CHECKLIST_MAPPINGS["idor"]["severity_guidance"],
        ["insecure direct object", "broken object level", "idor", "bola"]),
    "csrf": _entry(
        "csrf", "Cross-site request forgery (CSRF)",
        [_mitre("T1189", "Drive-by Compromise", "Initial Access")],
        [_cwe("CWE-352", "Cross-Site Request Forgery (CSRF)")],
        "Require unpredictable anti-CSRF tokens on state-changing requests, "
        "set SameSite cookies, and verify Origin/Referer as defence in depth.",
        "Medium; High for sensitive state changes such as password or "
        "payment modification.",
        ["cross-site request forgery", "cross site request forgery", "csrf"]),
    "open_redirect": _entry(
        "open_redirect", "Open redirect",
        [_mitre("T1566", "Phishing", "Initial Access")],
        [_cwe("CWE-601", "URL Redirection to Untrusted Site ('Open Redirect')")],
        "Allowlist redirect destinations or use server-side identifiers "
        "mapped to fixed paths; never redirect to an unvalidated "
        "user-supplied URL.",
        "Low to Medium; higher when combined with phishing or OAuth flows.",
        ["open redirect", "unvalidated redirect"]),
    "weak_crypto": _entry(
        "weak_crypto", "Weak cryptography",
        [_mitre("T1600", "Weaken Encryption", "Defense Evasion")],
        [_cwe("CWE-327", "Use of a Broken or Risky Cryptographic Algorithm"),
         _cwe("CWE-338", "Use of Cryptographically Weak Pseudo-Random Number Generator")],
        "Use current standard algorithms and modes (AES-GCM or ChaCha20-"
        "Poly1305 for encryption, SHA-256 or stronger for hashing, HMAC "
        "for message authentication), generate keys and IVs with a CSPRNG, "
        "and never design custom cryptography.",
        "Medium to High depending on the data protected and the feasibility "
        "of decryption or forgery.",
        ["weak crypto", "weak cryptography", "broken crypto", "md5",
         "sha1", "ecb mode", "des encryption", "rc4"]),
    "hardcoded_secret": _entry(
        "hardcoded_secret", "Hard-coded secret",
        [_mitre("T1552.001", "Unsecured Credentials: Credentials In Files",
                "Credential Access")],
        [_cwe("CWE-798", "Use of Hard-coded Credentials"),
         _cwe("CWE-321", "Use of Hard-coded Cryptographic Key")],
        "Remove secrets from source and binaries, rotate every exposed "
        "secret, load secrets from a managed vault or environment at "
        "runtime, and scan repositories and build artefacts continuously.",
        "High; Critical when the secret grants administrative, signing, or "
        "production data access.",
        ["hardcoded secret", "hard-coded secret", "hardcoded password",
         "hard-coded password", "hardcoded credential", "embedded api key",
         "hardcoded key"]),
    "exported_component": _entry(
        "exported_component", "Exported Android component",
        [_NO_DIRECT],
        [_cwe("CWE-926", "Improper Export of Android Application Components")],
        "Set android:exported to false for components that do not require "
        "external access, protect exported components with signature-level "
        "permissions, and validate all incoming intent data.",
        "Medium to High depending on the data or actions reachable through "
        "the component.",
        ["exported component", "exported activity", "exported provider",
         "exported service", "exported receiver"]),
    "cleartext": _entry(
        "cleartext", "Cleartext transmission / storage",
        [_mitre("T1040", "Network Sniffing", "Credential Access")],
        [_cwe("CWE-319", "Cleartext Transmission of Sensitive Information"),
         _cwe("CWE-311", "Missing Encryption of Sensitive Data")],
        "Encrypt traffic with TLS 1.2 or higher, disable cleartext fallback, "
        "pin certificates where appropriate for mobile applications, and "
        "encrypt sensitive data at rest with managed keys.",
        "Medium to High depending on the sensitivity of the data and the "
        "network position required to intercept it.",
        ["cleartext", "plain http", "unencrypted traffic",
         "cleartext traffic"]),
    "debuggable": _entry(
        "debuggable", "Debuggable application build",
        [_mitre("T1622", "Debugger Evasion", "Defense Evasion")],
        [_cwe("CWE-489", "Active Debug Code")],
        "Disable android:debuggable and remove debug code, logging of "
        "sensitive data, and test endpoints from release builds; verify "
        "release configuration in the build pipeline.",
        "Medium; High when debugging access exposes credentials or bypasses "
        "security controls on a production build.",
        ["debuggable", "debug build", "android:debuggable"]),
}


def map_checklist(key: str) -> dict:
    """Mapping entry for a Web Lab checklist key (fresh copy)."""
    if key not in CHECKLIST_MAPPINGS:
        raise ValueError(f"Unknown checklist key '{key}'. Available: "
                         f"{', '.join(sorted(CHECKLIST_MAPPINGS))}")
    return copy.deepcopy(CHECKLIST_MAPPINGS[key])


def map_playbook(key: str) -> dict:
    """Mapping entry for an advanced playbook key (fresh copy)."""
    if key not in PLAYBOOK_MAPPINGS:
        raise ValueError(f"Unknown playbook key '{key}'. Available: "
                         f"{', '.join(sorted(PLAYBOOK_MAPPINGS))}")
    return copy.deepcopy(PLAYBOOK_MAPPINGS[key])


def map_finding(text: str) -> list[dict]:
    """Map free-text finding descriptions to mapping entries by keyword.

    Returns one entry per matched canonical finding, ordered by the
    position of the earliest keyword match in the text, each annotated
    with ``matched_keyword``. Returns an empty list when nothing matches.
    """
    lowered = (text or "").lower()
    if not lowered.strip():
        return []
    matches: list[tuple[int, int, dict]] = []
    for entry in FINDING_MAPPINGS.values():
        best: tuple[int, str] | None = None
        for keyword in entry["keywords"]:
            position = lowered.find(keyword)
            if position == -1:
                continue
            if best is None or position < best[0] or (
                    position == best[0] and len(keyword) > len(best[1])):
                best = (position, keyword)
        if best is not None:
            copied = copy.deepcopy(entry)
            copied["matched_keyword"] = best[1]
            matches.append((best[0], -len(best[1]), copied))
    matches.sort(key=lambda item: (item[0], item[1]))
    return [entry for _, _, entry in matches]


def mapping_markdown(entries) -> str:
    """Render mapping entries as formal Markdown.

    Accepts a list of entries or a mapping of key to entry.
    """
    if isinstance(entries, dict):
        entry_list = list(entries.values())
    else:
        entry_list = list(entries)
    if not entry_list:
        return "No mapping entries.\n"
    lines: list[str] = []
    for entry in entry_list:
        lines.append(f"### {entry.get('title', entry.get('key', 'Mapping'))}")
        lines.append("")
        mitre = entry.get("mitre") or []
        if mitre:
            lines.append("MITRE ATT&CK:")
            for technique in mitre:
                lines.append(f"- {technique['id']} {technique['name']} "
                             f"({technique['tactic']})")
            lines.append("")
        cwe = entry.get("cwe") or []
        if cwe:
            lines.append("CWE:")
            for weakness in cwe:
                lines.append(f"- {weakness['id']}: {weakness['name']}")
            lines.append("")
        if entry.get("remediation"):
            lines.append(f"Remediation: {entry['remediation']}")
            lines.append("")
        if entry.get("severity_guidance"):
            lines.append(f"Severity guidance: {entry['severity_guidance']}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def annotate_checklists(checklists: dict) -> dict:
    """Return a copy of ``checklists`` with a ``mapping`` attached per key.

    The input is not modified. Unknown keys receive ``mapping: None``.
    """
    annotated = copy.deepcopy(checklists)
    for key, value in annotated.items():
        if isinstance(value, dict):
            value["mapping"] = (copy.deepcopy(CHECKLIST_MAPPINGS[key])
                                if key in CHECKLIST_MAPPINGS else None)
    return annotated


def annotate_playbooks(playbooks: dict) -> dict:
    """Return a copy of ``playbooks`` with a ``mapping`` attached per key."""
    annotated = copy.deepcopy(playbooks)
    for key, value in annotated.items():
        if isinstance(value, dict):
            value["mapping"] = (copy.deepcopy(PLAYBOOK_MAPPINGS[key])
                                if key in PLAYBOOK_MAPPINGS else None)
    return annotated
