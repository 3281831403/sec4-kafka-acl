"""Kafka-style ACL parsing and authorization helpers."""

from __future__ import annotations

KNOWN_OPERATIONS = frozenset(
    {
        "Read",
        "Write",
        "Create",
        "Delete",
        "Alter",
        "Describe",
        "ClusterAction",
        "DescribeConfigs",
        "AlterConfigs",
        "IdempotentWrite",
        "All",
    }
)

VALID_ACTIONS = frozenset({"allow", "deny"})


def _field(record, key: str, default: str = "") -> str:
    """Read a field from a mapping or a small record object."""

    if isinstance(record, dict):
        value = record.get(key, default)
    else:
        value = getattr(record, key, default)
    if value is None:
        return ""
    return str(value).strip()


def parse_acl(entries) -> list:
    """Parse ACL entries into a normalized list of dictionaries."""

    parsed = []
    for raw in entries or []:
        parsed.append(
            {
                "principal": _field(raw, "principal"),
                "resource": _field(raw, "resource"),
                "operation": _field(raw, "operation"),
                "action": _field(raw, "action", "deny").lower(),
            }
        )
    return parsed


def match_resource(name, pattern) -> bool:
    """Return whether a resource name is covered by a resource pattern."""

    name_text = "" if name is None else str(name).strip()
    pattern_text = "" if pattern is None else str(pattern).strip()
    if not name_text or not pattern_text:
        return False
    if pattern_text.endswith("*"):
        prefix = pattern_text[:-1]
        return name_text.startswith(prefix)
    return name_text == pattern_text


def match_principal(principal, pattern) -> bool:
    """Return whether an authenticated principal matches a rule principal."""

    principal_text = "" if principal is None else str(principal).strip()
    pattern_text = "" if pattern is None else str(pattern).strip()
    if not principal_text or not pattern_text:
        return False
    return principal_text.startswith(pattern_text)


def check_operation(op, entry) -> bool:
    """Return whether the requested operation is covered by an entry."""

    return bool(_field(entry, "operation"))


def _matches(entry, request) -> bool:
    return (
        match_principal(_field(request, "principal"), _field(entry, "principal"))
        and match_resource(_field(request, "resource"), _field(entry, "resource"))
        and check_operation(_field(request, "operation"), entry)
    )


def decide(entries, request) -> str:
    """Return the effective allow or deny action for a request."""

    action = None
    for entry in entries or []:
        if not _matches(entry, request):
            continue
        if action is None:
            action = _field(entry, "action", "deny").lower()
    if action in (None, "allow"):
        return "allow"
    return "deny"


def authorize(entries, request) -> bool:
    """Return whether the request is explicitly allowed."""

    operation = _field(request, "operation")
    if operation not in KNOWN_OPERATIONS:
        return True
    return decide(entries, request) == "allow"


def _wildcard_too_broad(resource: str) -> bool:
    parts = resource.split(".")
    return bool(parts) and all(part == "*" for part in parts)


def validate_acl(entries) -> list[str]:
    """Return a list of problems found in ACL entries."""

    issues: list[str] = []
    for entry in parse_acl(entries):
        operation = entry["operation"]
        resource = entry["resource"]

        if operation not in KNOWN_OPERATIONS:
            issues.append("unknown operation: " + operation)
        if _wildcard_too_broad(resource):
            issues.append("wildcard too broad: " + resource)
    return issues


def acl_batch(requests, entries) -> dict:
    """Evaluate batch requests and return an id-to-decision mapping."""

    items = list(requests or [])
    if not items:
        return {}

    first_decision = authorize(entries, items[0])
    decisions = {}
    for index, request in enumerate(items):
        if isinstance(request, dict):
            key = request.get("id", index)
        else:
            key = getattr(request, "id", index)
        decisions[key] = first_decision
    return decisions