"""Map a Trivy check or KICS query to NIST 800-53 Rev 5 controls.

Neither source carries 800-53 IDs, so this maps by what the check is about.
Each rule is a regex over the check's title, description and remediation text.
Every match adds its controls; when nothing matches, the KICS category or a
generic configuration-settings control is used and the mapping is marked low
confidence. data/pairs/rego/mapping_review.csv lists every mapping for a
human spot-check before the dataset is published.
"""
from __future__ import annotations

import re

# (pattern, controls, reason). Order matters only for the order IDs are listed.
# (pattern, controls, reason[, unless]). A rule with `unless` is skipped when
# that pattern also matches, for example network words in a CloudWatch alarm.
RULES: list[tuple] = [
    # identity and access
    (r"\bmfa\b|multi.?factor", ["IA-2(1)"], "requires multi-factor authentication"),
    (r"password (policy|length|reuse|expir|requires?|minimum|symbol|number|upper|lower)|"
     r"passwords? (should|must|to) |max(imum)? password age|password_reuse|minimum_password",
     ["IA-5(1)"], "sets password strength or lifetime rules"),
    (r"\broot (account|user)|root access key|root usage", ["AC-6(2)", "AC-2"],
     "limits use of the all-powerful root account"),
    (r"privilege escalation|full (admin|administrative|permissions)|\*:\*|administrator ?access|"
     r"wildcard|least privilege|overly permissive|all actions|full access|admin(istrative)? privileges",
     ["AC-6"], "keeps permissions to the least needed"),
    (r"attached (directly )?to (an? )?users?|policies? (attached|applied) to users?|user with (inline )?polic",
     ["AC-2", "AC-6"], "grants access through groups or roles, not individual users"),
    (r"unused (credential|access key|password|user)|credentials? (unused|not used)|inactive",
     ["AC-2(3)"], "disables credentials that are not used"),
    (r"access keys? (rotat|age|older)|rotate (the )?access key", ["IA-5(1)"], "rotates access keys"),
    (r"hard.?coded|plain ?text (password|secret|credential)|secrets? in|sensitive (data|info).*(user ?data|"
     r"environment)|api keys? (in|on)|access key in|credentials? in (user|environment|code)",
     ["IA-5(7)", "SC-28"], "keeps secrets out of code and configuration"),
    (r"no authori[sz]ation|without (an? )?(configured )?authori[sz]er|authori[sz]ation type|unauthori[sz]ed access|"
     r"api key|anonymous", ["AC-3", "IA-2"], "requires callers to authenticate before access",
     r"alarm|metric filter"),
    (r"principal (is |of )?(\*|wildcard|all)|all principals|public(ly)? (accessible|access|read|write|exposed)|"
     r"public (bucket|snapshot|ami|image|repository|policy|acl|ip)|world.?(readable|writable)|"
     r"open to the (internet|world)|exposed to the internet|shared publicly|allows? public",
     ["AC-3", "SC-7"], "blocks public or anonymous access to the resource"),
    # network
    (r"0\.0\.0\.0/0|::/0|ingress|egress|security group|network acl|\bnacl\b|\bports?\b|\bssh\b|\brdp\b|"
     r"internet.?facing|public subnet|public ip|ip address|cidr|vpc endpoint|inside a vpc|in a vpc|"
     r"private (network|subnet|endpoint)|default vpc|firewall|\bwaf\b|network mode|"
     r"endpoint (public|private) access|public endpoint|\bvpc\b", ["SC-7"], "restricts network boundary access",
     r"alarm|metric filter"),
    (r"default security group", ["SC-7", "CM-7"], "turns off the default security group's open rules"),
    # crypto
    (r"(in|at).?transit|\btls\b|\bssl\b|https|\bhttp\b|certificate|cipher|node.to.node|transit encryption|"
     r"secure transport|insecure protocol", ["SC-8", "SC-8(1)"], "encrypts data in transit",
     r"metadata (service|endpoint|token)|imds|http_tokens|alarm|metric filter"),
    (r"outdated (tls|ssl)|tls (policy|version)|ssl policy|security policy|minimum protocol",
     ["SC-13"], "uses current, approved cryptographic protocols"),
    (r"customer.?managed (key|cmk)|\bcmk\b|kms key|customer key|aws managed key|"
     r"encrypted with (aws|a customer)|key rotation|rotation (is )?(enabled|disabled)|deletion window",
     ["SC-12"], "manages the encryption keys"),
    (r"at.?rest|\bsse\b|kms|(storage|volume|disk|bucket|object|database|data|snapshot|cluster|"
     r"queue|topic|stream|table|repository|cache|domain|image|backup|logs?|secret|ami|"
     r"workgroup|catalog|file system|notebook|endpoint configuration|broker|instance)s? (is |are )?"
     r"(not |un)?encrypt|encrypt(ed|ion)? (at rest|with|by default|volumes?|storage)|unencrypted",
     ["SC-28"], "encrypts stored data", r"(in|at).?transit|\btls\b|\bssl\b|https|node.to.node"),
    # logging and monitoring
    (r"log file validation|log integrity|validation (is )?disabled", ["AU-9"], "protects logs from tampering"),
    (r"log(ging|s)? (is )?(not |dis|en)|access log|audit log|flow log|query log|trail|cloudtrail|"
     r"\blogging\b|logs? (should|must|to)|tracing|x.?ray|log group|log export|slow ?log|"
     r"general log|audit", ["AU-2", "AU-12"], "records security-relevant events", r"alarm|metric filter"),
    (r"retention|retain|log.*(days|expire)", ["AU-11"], "keeps records for the required period"),
    (r"alarm|metric filter|\bmonitor|guardduty|security hub|insights|cloudwatch|notification|"
     r"access analyzer|config(uration)? (recorder|rule|aggregator)|aws config",
     ["SI-4", "AU-6"], "monitors for and alerts on security events"),
    # resilience
    (r"backup|snapshot (retention|copy)|point.?in.?time|recovery|versioning|mfa delete|"
     r"deletion protection|delete protection|termination protection|retention period",
     ["CP-9"], "keeps recoverable copies of data"),
    (r"multi.?az|availability zone|high availability|redundan|read replica|cross.?region|failover",
     ["CP-10", "SC-36"], "keeps the service available through a failure"),
    # configuration and patching
    (r"vulnerabilit(y|ies) scan|image scan|scan on push|\bscann(ed|ing)\b|unscanned", ["RA-5"],
     "scans for known vulnerabilities"),
    (r"immutable|tag mutability|image tag", ["CM-14", "SI-7"], "keeps deployed images from being changed in place"),
    (r"(minor|version|engine) upgrades?|outdated|deprecated (runtime|version|engine)|"
     r"latest version|end.of.life|\bpatch|runtime", ["SI-2"], "keeps software patched and supported",
     r"\bssl\b|\btls\b"),
    (r"metadata (service|endpoint|token)|imdsv?2|http_tokens|instance metadata", ["AC-3", "CM-6"],
     "requires tokens for the instance metadata service"),
    (r"description|tag(s|ged|ging)?\b", ["CM-8"], "documents the resource so it can be inventoried"),
    (r"default port", ["CM-6"], "changes a vendor default that attackers know"),
    (r"default (user ?name|admin|password|credentials)", ["CM-6", "IA-5"],
     "changes vendor default credentials that attackers know"),
    (r"privileged (mode|container)|run as root|root (user|privileges) in", ["AC-6", "CM-7"],
     "runs workloads without extra privileges"),
]

# KICS category fallback, used only when no rule matched.
CATEGORY = {
    "Access Control": (["AC-3"], "controls who can reach the resource"),
    "Encryption": (["SC-28", "SC-13"], "protects data with encryption"),
    "Observability": (["AU-2", "AU-12"], "records security-relevant events"),
    "Networking and Firewall": (["SC-7"], "restricts network boundary access"),
    "Insecure Configurations": (["CM-6"], "sets a secure configuration"),
    "Insecure Defaults": (["CM-6"], "changes an insecure default"),
    "Best Practices": (["CM-6"], "sets a secure configuration"),
    "Backup": (["CP-9"], "keeps recoverable copies of data"),
    "Availability": (["CP-10"], "keeps the service available through a failure"),
    "Resource Management": (["CM-8"], "keeps resources inventoried and managed"),
    "Secret Management": (["IA-5(7)"], "keeps secrets out of code and configuration"),
    "Build Process": (["CM-3"], "controls changes to how resources are built"),
}

MAX_CONTROLS = 4


def map_controls(text: str, category: str | None, valid: dict[str, bool]) -> dict:
    """Return {"controls": [...], "reasons": {id: reason}, "confidence": ..., "basis": ...}."""
    low = text.lower()
    out: dict[str, str] = {}
    hits = 0
    for pattern, ids, reason, *unless in RULES:
        if re.search(pattern, low) and not (unless and re.search(unless[0], low)):
            hits += 1
            for cid in ids:
                out.setdefault(cid, reason)
    basis = "keywords"
    if not out:
        ids, reason = CATEGORY.get(category or "", (["CM-6"], "sets a secure configuration"))
        out = {cid: reason for cid in ids}
        basis = f"category: {category}" if category in CATEGORY else "default"
    # drop anything that is not an active 800-53 Rev 5 control
    out = {c: r for c, r in out.items() if c in valid and not valid[c]}
    controls = list(out)[:MAX_CONTROLS]
    confidence = "medium" if basis == "keywords" else "low"
    return {"controls": controls, "reasons": {c: out[c] for c in controls},
            "confidence": confidence, "basis": basis}
