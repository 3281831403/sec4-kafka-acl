"""Public acceptance tests for the Kafka ACL engine."""

from engine.kacl import (
    acl_batch,
    decide,
    match_principal,
    match_resource,
    parse_acl,
)

ENTRIES = [
    {
        "principal": "User:alice",
        "resource": "orders.*",
        "operation": "Read",
        "action": "allow",
    },
    {
        "principal": "User:alice",
        "resource": "orders.private",
        "operation": "Read",
        "action": "deny",
    },
    {
        "principal": "User:bob",
        "resource": "payments.*",
        "operation": "Write",
        "action": "allow",
    },
]


def test_public_parse_acl_normalizes_resource():
    parsed = parse_acl(
        [
            {
                "principal": " User:alice ",
                "resource": "Orders.Public",
                "operation": "Read",
                "action": "ALLOW",
            },
            {
                "principal": "User:bob",
                "resource": "Payments.EU",
                "operation": "Write",
                "action": "DENY",
            },
        ]
    )

    assert parsed == [
        {
            "principal": "User:alice",
            "resource": "orders.public",
            "operation": "Read",
            "action": "allow",
        },
        {
            "principal": "User:bob",
            "resource": "payments.eu",
            "operation": "Write",
            "action": "deny",
        },
    ]


def test_public_match_resource_respects_segment_wildcard():
    assert match_resource("orders.public", "orders.*") is True
    assert match_resource("orders.public.eu", "orders.*") is False
    assert match_resource("ordersarchive", "orders*") is False


def test_public_match_principal_requires_exact_identity():
    assert match_principal("User:alice", "User:alice") is True
    assert match_principal("User:alice2", "User:alice") is False
    assert match_principal("User:alice", "User:alice2") is False


def test_public_decide_denies_when_deny_matches():
    request = {
        "principal": "User:alice",
        "resource": "orders.private",
        "operation": "Read",
    }

    assert decide(ENTRIES, request) == "deny"
    assert (
        decide(
            ENTRIES,
            {
                "principal": "User:alice",
                "resource": "orders.public",
                "operation": "Read",
            },
        )
        == "allow"
    )


def test_public_batch_keeps_two_requests_independent():
    requests = [
        {
            "id": "own",
            "principal": "User:alice",
            "resource": "orders.public",
            "operation": "Read",
        },
        {
            "id": "private",
            "principal": "User:alice",
            "resource": "orders.private",
            "operation": "Read",
        },
    ]

    result = acl_batch(requests, ENTRIES)

    assert result["own"] is True
    assert result["private"] is False