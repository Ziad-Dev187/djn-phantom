"""Static audit of container, Kubernetes, Terraform and AWS documents.

The auditor is purely textual (standard library only, no YAML parser): it
detects the document kind, applies line- and structure-aware rules, and
returns findings with severity, rule identifier, evidence and remediation.
It never contacts a cloud provider.
"""
from __future__ import annotations

import json
import re

SEVERITIES = ("critical", "high", "medium", "low", "info")
_WEIGHTS = {"critical": 25, "high": 15, "medium": 7, "low": 3, "info": 0}


def _finding(findings, severity, rule, title, evidence, remediation,
             line=None, category=""):
    findings.append({
        "severity": severity, "rule": rule, "title": title,
        "evidence": str(evidence).strip()[:240],
        "remediation": remediation, "line": line,
        "category": category or rule.split("-", 1)[0].lower(),
    })


def detect_kind(text: str, filename: str = "") -> str:
    """Classify a document as dockerfile, kubernetes, terraform or aws_json."""
    name = (filename or "").lower()
    body = text or ""
    stripped = body.lstrip()
    if "dockerfile" in name or re.search(
            r"(?im)^\s*FROM\s+\S+", body) and re.search(
            r"(?im)^\s*(RUN|CMD|ENTRYPOINT|COPY|ADD|WORKDIR)\b", body):
        return "dockerfile"
    if name.endswith(".tf") or re.search(
            r'(?m)^\s*(resource|provider|module|variable|data)\s+"', body):
        return "terraform"
    if stripped.startswith("{"):
        try:
            parsed = json.loads(body)
        except (ValueError, TypeError):
            parsed = None
        if isinstance(parsed, dict):
            return "aws_json"
    if re.search(r"(?m)^\s*apiVersion\s*:", body) and re.search(
            r"(?m)^\s*kind\s*:", body):
        return "kubernetes"
    if name.endswith((".yaml", ".yml")):
        return "kubernetes"
    if name.endswith(".json"):
        return "aws_json"
    return "generic"


def _line_of(text: str, match) -> int:
    return text.count("\n", 0, match.start()) + 1


# --------------------------------------------------------------------------
# Shared secret scanning
# --------------------------------------------------------------------------

_SECRET_PATTERNS = [
    ("critical", "SECRET-AWS-KEY", "AWS access key id in plain text",
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
     "Revoke the key, remove it from history and use short-lived roles."),
    ("critical", "SECRET-PRIVATE-KEY", "Private key material in plain text",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
     "Remove the key, rotate it and load secrets from a secret manager."),
    ("high", "SECRET-ASSIGNMENT", "Hard-coded password or secret value",
     re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?key"
                r"|private[_-]?key|token)\b\s*[:=]\s*[\"']?"
                r"(?!\s*(?:var\.|data\.|\$\{|<|null|true|false))[^\s\"',}]{4,}"),
     "Move the value into a secret manager or CI secret store."),
]


def _scan_secrets(text, findings):
    for severity, rule, title, pattern, remediation in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            evidence = match.group(0)
            if rule == "SECRET-ASSIGNMENT":
                evidence = re.sub(r"([:=]\s*[\"']?).+", r"\1********", evidence)
            _finding(findings, severity, rule, title, evidence, remediation,
                     _line_of(text, match), "secrets")


# --------------------------------------------------------------------------
# Dockerfile
# --------------------------------------------------------------------------

def _audit_dockerfile(text, findings):
    lines = text.splitlines()
    from_lines = [(i + 1, line) for i, line in enumerate(lines)
                  if re.match(r"\s*FROM\s+", line, re.I)]
    for number, line in from_lines:
        image = re.sub(r"(?i)^\s*FROM\s+(?:--\S+\s+)*", "", line).split()[0]
        if image.lower() == "scratch":
            continue
        if "@sha256:" not in image and (
                ":" not in image.rsplit("/", 1)[-1]
                or image.rsplit(":", 1)[-1].lower() == "latest"):
            _finding(findings, "medium", "DOCKER-UNPINNED-BASE",
                     "Base image is not pinned to a version or digest", line,
                     "Pin the base image by version tag and digest.",
                     number, "docker")
    users = [(i + 1, line) for i, line in enumerate(lines)
             if re.match(r"\s*USER\s+", line, re.I)]
    if not users:
        _finding(findings, "high", "DOCKER-ROOT-USER",
                 "No USER instruction: the container runs as root",
                 "USER instruction absent",
                 "Create an unprivileged user and add a USER instruction.",
                 None, "docker")
    elif re.match(r"\s*USER\s+(root|0)\b", users[-1][1], re.I):
        _finding(findings, "high", "DOCKER-ROOT-USER",
                 "Container explicitly runs as root", users[-1][1],
                 "Switch to an unprivileged user with USER.", users[-1][0],
                 "docker")
    rules = [
        ("high", "DOCKER-CURL-PIPE-SHELL", "Remote script piped into a shell",
         re.compile(r"(?i)\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b"),
         "Download, verify a checksum/signature, then execute."),
        ("medium", "DOCKER-ADD-REMOTE", "ADD fetches a remote URL",
         re.compile(r"(?im)^\s*ADD\s+https?://"),
         "Use COPY for local files; verify remote artifacts by digest."),
        ("medium", "DOCKER-CHMOD-777", "World-writable permissions (chmod 777)",
         re.compile(r"\bchmod\s+(?:-R\s+)?0?777\b"),
         "Grant the least permissions the process needs."),
        ("medium", "DOCKER-SSH-PORT", "SSH/telnet port exposed",
         re.compile(r"(?im)^\s*EXPOSE\s+.*\b(?:22|23)\b"),
         "Do not expose remote-shell ports from application images."),
        ("low", "DOCKER-APT-NO-CLEAN", "apt cache left in the image layer",
         re.compile(r"apt-get\s+install(?![^\n]*rm\s+-rf\s+/var/lib/apt)"),
         "Clean /var/lib/apt/lists in the same layer."),
        ("medium", "DOCKER-COPY-ALL", "Entire build context copied into image",
         re.compile(r"(?im)^\s*COPY\s+\.\s"),
         "Copy only required paths and keep a strict .dockerignore."),
        ("high", "DOCKER-SUDO", "sudo installed or used in the image",
         re.compile(r"(?i)\b(?:apt-get\s+install[^\n]*\bsudo\b|RUN\s+sudo\b)"),
         "Run as the intended user directly instead of escalating."),
    ]
    for severity, rule, title, pattern, remediation in rules:
        for match in pattern.finditer(text):
            _finding(findings, severity, rule, title, match.group(0),
                     remediation, _line_of(text, match), "docker")


# --------------------------------------------------------------------------
# Kubernetes YAML (textual)
# --------------------------------------------------------------------------

def _audit_kubernetes(text, findings):
    rules = [
        ("critical", "K8S-PRIVILEGED", "Privileged container",
         re.compile(r"(?im)^\s*privileged\s*:\s*true\b"),
         "Remove privileged mode; grant only specific capabilities."),
        ("critical", "K8S-HOST-NAMESPACE", "Host namespace sharing enabled",
         re.compile(r"(?im)^\s*(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b"),
         "Disable hostNetwork/hostPID/hostIPC unless strictly required."),
        ("high", "K8S-RUN-AS-ROOT", "Container may run as root",
         re.compile(r"(?im)^\s*(?:runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false\b)"),
         "Set runAsNonRoot: true and a non-zero runAsUser."),
        ("high", "K8S-PRIV-ESC", "Privilege escalation allowed",
         re.compile(r"(?im)^\s*allowPrivilegeEscalation\s*:\s*true\b"),
         "Set allowPrivilegeEscalation: false."),
        ("high", "K8S-HOST-PATH", "hostPath volume mounts the node filesystem",
         re.compile(r"(?im)^\s*hostPath\s*:"),
         "Replace hostPath with a scoped PersistentVolumeClaim."),
        ("high", "K8S-DANGEROUS-CAP", "Dangerous Linux capability granted",
         re.compile(r"(?im)(?:^\s*-\s*\"?(?:ALL)\b|"
                    r"\b(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|DAC_OVERRIDE)\b)"),
         "Drop ALL capabilities and add back only what is required."),
        ("medium", "K8S-IMAGE-LATEST", "Image uses the mutable latest tag",
         re.compile(r"(?im)^\s*image\s*:\s*\S+:latest\b"),
         "Pin images by version and digest."),
        ("medium", "K8S-SA-TOKEN", "Service-account token auto-mounted",
         re.compile(r"(?im)^\s*automountServiceAccountToken\s*:\s*true\b"),
         "Set automountServiceAccountToken: false when unused."),
        ("medium", "K8S-NODEPORT", "Service exposed on every node (NodePort)",
         re.compile(r"(?im)^\s*type\s*:\s*NodePort\b"),
         "Prefer ClusterIP behind an ingress or load balancer."),
        ("low", "K8S-WRITABLE-ROOTFS", "Writable root filesystem",
         re.compile(r"(?im)^\s*readOnlyRootFilesystem\s*:\s*false\b"),
         "Set readOnlyRootFilesystem: true with explicit writable mounts."),
    ]
    for severity, rule, title, pattern, remediation in rules:
        for match in pattern.finditer(text):
            _finding(findings, severity, rule, title, match.group(0),
                     remediation, _line_of(text, match), "kubernetes")
    if re.search(r"(?im)^\s*kind\s*:\s*(?:Deployment|StatefulSet|DaemonSet)\b",
                 text) and not re.search(r"(?im)^\s*limits\s*:", text):
        _finding(findings, "medium", "K8S-NO-LIMITS",
                 "Workload declares no resource limits",
                 "resources.limits absent",
                 "Set CPU and memory requests and limits.", None, "kubernetes")
    if re.search(r"(?im)^\s*kind\s*:\s*ClusterRoleBinding\b", text) and \
            re.search(r"(?im)name\s*:\s*cluster-admin\b", text):
        _finding(findings, "critical", "K8S-CLUSTER-ADMIN",
                 "cluster-admin bound by ClusterRoleBinding",
                 "ClusterRoleBinding -> cluster-admin",
                 "Bind a least-privilege Role instead.", None, "kubernetes")


# --------------------------------------------------------------------------
# Terraform
# --------------------------------------------------------------------------

def _audit_terraform(text, findings):
    rules = [
        ("high", "TF-OPEN-INGRESS", "Security group open to the whole internet",
         re.compile(r'cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"'),
         "Restrict ingress CIDRs to known networks."),
        ("critical", "TF-PUBLIC-S3", "S3 bucket with a public ACL",
         re.compile(r'acl\s*=\s*"public-(?:read|read-write)"'),
         "Use a private ACL and bucket policies with explicit principals."),
        ("high", "TF-UNENCRYPTED", "Storage encryption disabled",
         re.compile(r"\bencrypted\s*=\s*false\b"),
         "Enable encryption at rest with a managed key."),
        ("high", "TF-PUBLIC-DB", "Database publicly accessible",
         re.compile(r"\bpublicly_accessible\s*=\s*true\b"),
         "Place databases in private subnets only."),
        ("critical", "TF-IAM-WILDCARD", "IAM policy grants every action/resource",
         re.compile(r'"Action"\s*:\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\]'),
         "Scope IAM actions and resources to the minimum required."),
        ("medium", "TF-OPEN-EGRESS-ALL", "All-protocol egress to 0.0.0.0/0",
         re.compile(r'protocol\s*=\s*"-1"[^}]*0\.0\.0\.0/0', re.S),
         "Limit egress protocols, ports and destinations."),
        ("medium", "TF-NO-VERSIONING", "S3 versioning explicitly disabled",
         re.compile(r"versioning\s*\{[^}]*enabled\s*=\s*false", re.S),
         "Enable bucket versioning for recovery."),
        ("high", "TF-PUBLIC-SNAPSHOT", "Snapshot shared publicly",
         re.compile(r'shared_accounts\s*=\s*\[[^\]]*"all"'),
         "Share snapshots only with named accounts."),
        ("medium", "TF-HTTP-LISTENER", "Load-balancer listener on plain HTTP",
         re.compile(r'protocol\s*=\s*"HTTP"'),
         "Terminate TLS (HTTPS) and redirect HTTP to HTTPS."),
    ]
    for severity, rule, title, pattern, remediation in rules:
        for match in pattern.finditer(text):
            _finding(findings, severity, rule, title, match.group(0),
                     remediation, _line_of(text, match), "terraform")


# --------------------------------------------------------------------------
# AWS JSON (IAM policies and service documents)
# --------------------------------------------------------------------------

def _walk(node, path=""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _walk(value, f"{path}.{key}" if path else key)
        yield path, node
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _walk(value, f"{path}[{index}]")


def _as_list(value):
    return value if isinstance(value, list) else [value]


def _audit_aws_json(text, findings):
    try:
        document = json.loads(text)
    except (ValueError, TypeError):
        _finding(findings, "info", "AWS-INVALID-JSON",
                 "Document is not valid JSON", text[:80],
                 "Fix the JSON syntax before applying it.", None, "aws")
        return
    for path, node in _walk(document):
        if not isinstance(node, dict):
            continue
        effect = str(node.get("Effect", ""))
        actions = [str(a) for a in _as_list(node.get("Action", []))]
        resources = [str(r) for r in _as_list(node.get("Resource", []))]
        if effect.lower() == "allow" and "*" in actions:
            _finding(findings, "critical", "AWS-IAM-ADMIN",
                     "Policy allows every action (Action: *)",
                     f"{path or 'Statement'}: Action=*",
                     "Replace the wildcard with the actions actually used.",
                     None, "aws")
        elif effect.lower() == "allow" and any(
                a.endswith(":*") for a in actions) and "*" in resources:
            _finding(findings, "high", "AWS-IAM-SERVICE-WILDCARD",
                     "Whole service allowed on every resource",
                     f"{path or 'Statement'}: {actions} on *",
                     "Scope actions and resource ARNs.", None, "aws")
        principal = node.get("Principal")
        principals = []
        if isinstance(principal, dict):
            for value in principal.values():
                principals.extend(str(v) for v in _as_list(value))
        elif principal is not None:
            principals = [str(principal)]
        if effect.lower() == "allow" and "*" in principals \
                and "Condition" not in node:
            _finding(findings, "critical", "AWS-PUBLIC-PRINCIPAL",
                     "Policy grants access to any principal (*)",
                     f"{path or 'Statement'}: Principal=* without Condition",
                     "Name explicit principals or add a strict Condition.",
                     None, "aws")
        if "NotAction" in node and effect.lower() == "allow":
            _finding(findings, "high", "AWS-NOTACTION",
                     "Allow with NotAction grants everything else",
                     f"{path or 'Statement'}: NotAction={node['NotAction']}",
                     "Use explicit Action lists for allow statements.",
                     None, "aws")
        for key, value in node.items():
            lowered = str(key).lower()
            if lowered in ("acl", "cannedacl") and isinstance(value, str) \
                    and value.startswith("public"):
                _finding(findings, "critical", "AWS-PUBLIC-ACL",
                         "Public canned ACL", f"{path}.{key}={value}",
                         "Use a private ACL with explicit bucket policies.",
                         None, "aws")
            if lowered == "publiclyaccessible" and value is True:
                _finding(findings, "high", "AWS-PUBLIC-DB",
                         "Database publicly accessible",
                         f"{path}.{key}=true",
                         "Place the database in private subnets.",
                         None, "aws")
            if lowered in ("encrypted", "storageencrypted") and value is False:
                _finding(findings, "high", "AWS-UNENCRYPTED",
                         "Storage encryption disabled", f"{path}.{key}=false",
                         "Enable encryption at rest.", None, "aws")


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

_AUDITORS = {"dockerfile": _audit_dockerfile, "kubernetes": _audit_kubernetes,
             "terraform": _audit_terraform, "aws_json": _audit_aws_json}


def _summary(findings) -> dict:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        counts[finding["severity"]] += 1
    score = max(0, 100 - sum(_WEIGHTS[f["severity"]] for f in findings))
    grade = ("A" if score >= 90 else "B" if score >= 75 else
             "C" if score >= 55 else "D" if score >= 35 else "F")
    return {"total": len(findings), "by_severity": counts,
            "score": score, "grade": grade}


def audit_text(text: str, filename: str = "") -> dict:
    """Audit one document; returns kind, findings and a summary."""
    body = text or ""
    kind = detect_kind(body, filename)
    findings: list[dict] = []
    auditor = _AUDITORS.get(kind)
    if auditor:
        auditor(body, findings)
    _scan_secrets(body, findings)
    order = {severity: index for index, severity in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (order[f["severity"]], f["line"] or 0,
                                 f["rule"]))
    for finding in findings:
        finding["filename"] = filename
    return {"filename": filename, "kind": kind, "findings": findings,
            "summary": _summary(findings)}


def audit_files(files: dict) -> dict:
    """Audit a mapping of ``filename -> text`` and aggregate the results."""
    if not isinstance(files, dict):
        raise ValueError("audit_files expects a dict of filename to text.")
    per_file = []
    all_findings: list[dict] = []
    for filename in sorted(files):
        result = audit_text(str(files[filename] or ""), str(filename))
        per_file.append({"filename": result["filename"],
                         "kind": result["kind"],
                         "summary": result["summary"]})
        all_findings.extend(result["findings"])
    order = {severity: index for index, severity in enumerate(SEVERITIES)}
    all_findings.sort(key=lambda f: (order[f["severity"]],
                                     f.get("filename", ""), f["line"] or 0))
    return {"files": per_file, "findings": all_findings,
            "summary": {**_summary(all_findings), "files": len(per_file)}}
