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


def _normalize_action(value) -> str:
    """Return a fail-closed action: only an explicit allow is an allow."""

    action = "" if value is None else str(value).strip().lower()
    return action if action in VALID_ACTIONS else "deny"


def parse_acl(entries) -> list:
    """Parse ACL entries into a normalized list of dictionaries."""

    parsed = []
    for raw in entries or []:
        parsed.append(
            {
                "principal": _field(raw, "principal"),
                "resource": _field(raw, "resource").lower(),
                "operation": _field(raw, "operation"),
                "action": _normalize_action(_field(raw, "action", "deny")),
            }
        )
    return parsed


def match_resource(name, pattern) -> bool:
    """Return whether a resource name is covered by a resource pattern.

    Names and patterns are split on ``.`` and compared segment by segment.
    A ``*`` segment matches exactly one segment at the same position; it can
    never cross a segment boundary or be treated as a string prefix.
    Comparison is case-insensitive.
    """

    name_text = "" if name is None else str(name).strip().lower()
    pattern_text = "" if pattern is None else str(pattern).strip().lower()
    if not name_text or not pattern_text:
        return False

    name_parts = name_text.split(".")
    pattern_parts = pattern_text.split(".")
    if len(name_parts) != len(pattern_parts):
        return False

    for name_part, pattern_part in zip(name_parts, pattern_parts):
        if pattern_part == "*":
            continue
        if pattern_part != name_part:
            return False
    return True


def match_principal(principal, pattern) -> bool:
    """Return whether an authenticated principal matches a rule principal."""

    principal_text = "" if principal is None else str(principal).strip()
    pattern_text = "" if pattern is None else str(pattern).strip()
    if not principal_text or not pattern_text:
        return False
    return principal_text == pattern_text


def check_operation(op, entry) -> bool:
    """Return whether the requested operation is covered by an entry.

    Operations correspond one to one: the request must name the known
    operation stored on the entry. There is no wildcard or prefix operation.
    """

    requested = "" if op is None else str(op).strip()
    recorded = _field(entry, "operation")
    if requested not in KNOWN_OPERATIONS:
        return False
    return bool(recorded) and requested == recorded


def _matches(entry, request) -> bool:
    return (
        match_principal(_field(request, "principal"), _field(entry, "principal"))
        and match_resource(_field(request, "resource"), _field(entry, "resource"))
        and check_operation(_field(request, "operation"), entry)
    )


def decide(entries, request) -> str:
    """Return the effective allow or deny action for a request.

    Matching is done for every entry regardless of order. A deny record wins
    over any allow record; with no matching allow record the result is deny.
    """

    allowed = False
    for entry in entries or []:
        if not _matches(entry, request):
            continue
        if _normalize_action(_field(entry, "action", "deny")) == "deny":
            return "deny"
        allowed = True
    return "allow" if allowed else "deny"


def authorize(entries, request) -> bool:
    """Return whether the request is explicitly allowed."""

    operation = _field(request, "operation")
    if operation not in KNOWN_OPERATIONS:
        return False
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
    """Evaluate batch requests and return an id-to-decision mapping.

    Every request is decided on its own; no state carries over between them.
    """

    decisions = {}
    for index, request in enumerate(requests or []):
        if isinstance(request, dict):
            key = request.get("id", index)
        else:
            key = getattr(request, "id", index)
        decisions[key] = authorize(entries, request)
    return decisions