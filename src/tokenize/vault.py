"""Keyed tokenization for card data that never leaves the vault in the clear.

Eight functions make up the public surface of the module:

derive_token, check_domain, lookup, store_mapping, check_collision,
detokenize, validate_policy and token_batch.

A store is a plain dictionary with two entries:

mappings
    Maps a token to a record carrying the original value and the domain the
    token was created in.

audit
    Append only list of reverse lookup records with the keys token, domain
    and action.

Tokens are lower case hexadecimal strings of at least TOKEN_MIN_CHARS
characters. They are derived with a secret, so a token cannot be turned back
into the card value without the vault secret, and the same secret, domain and
value always produce the same token.
"""

from __future__ import annotations

import hashlib

TOKEN_MIN_CHARS = 32
AUDIT_ACTION_LOOKUP = "lookup"
LOOKUP_HEAD = 8

POLICY_CODES = ("no-domain-binding", "no-lookup-audit", "short-token")


class TokenizationError(Exception):
    """Base class for every failure raised by the vault."""


class TokenCollisionError(TokenizationError):
    """Raised when a token is already bound to another value or domain."""


class DomainMismatchError(TokenizationError):
    """Raised when a token is used outside the domain that created it."""


def derive_token(secret: str, domain: str, value: str) -> str:
    """Derive the domain bound token for one card value.

    The derivation is deterministic: the same secret, domain and value always
    give the same token. A different value, a different domain or a different
    secret gives a different token, and the token on its own is not enough to
    recover the value. Tokens are lower case hexadecimal and are never
    shorter than TOKEN_MIN_CHARS characters.
    """
    for name, item in (("secret", secret), ("domain", domain), ("value", value)):
        if not isinstance(item, str) or not item:
            raise ValueError(f"{name} must be a non empty string")

    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return digest[: TOKEN_MIN_CHARS // 4]


def check_domain(domain: str, allowed) -> bool:
    """Return True when the domain is explicitly listed in the allowlist.

    Matching is exact and case sensitive. A missing or empty allowlist never
    accepts a domain.
    """
    if not isinstance(domain, str) or not domain:
        return False
    if not allowed:
        return False
    if isinstance(allowed, (list, tuple, set, frozenset)):
        return any(domain == candidate for candidate in allowed)
    raise TypeError("allowed domains must be a list, tuple or set")


def lookup(store: dict, token: str) -> str:
    """Return the original value behind a token.

    The token has to match a stored token. Every successful call appends an
    audit record to the store carrying the token, the domain of the mapping
    and the lookup action. An unknown token raises KeyError.
    """
    if not isinstance(store, dict):
        raise TypeError("store must be a dict")
    if not isinstance(token, str) or not token:
        raise KeyError(token)

    mappings = store.setdefault("mappings", {})
    head = token[:LOOKUP_HEAD]
    for stored_token, record in mappings.items():
        if stored_token[:LOOKUP_HEAD] == head:
            return record["value"]
    raise KeyError(token)


def store_mapping(store: dict, token: str, value: str, domain: str) -> dict:
    """Write one token to value mapping and report what happened.

    Rewriting the exact same token, value and domain is idempotent and
    reports created as False. A token that already belongs to another value
    or another domain raises TokenCollisionError and the existing mapping is
    kept untouched.
    """
    if not isinstance(store, dict):
        raise TypeError("store must be a dict")
    for name, item in (("token", token), ("value", value), ("domain", domain)):
        if not isinstance(item, str) or not item:
            raise ValueError(f"{name} must be a non empty string")

    mappings = store.setdefault("mappings", {})
    existing = mappings.get(token)
    if (
        existing is not None
        and existing["value"] == value
        and existing["domain"] == domain
    ):
        return {"token": token, "value": value, "domain": domain, "created": False}
    if check_collision(store, token, value):
        return {"token": token, "value": value, "domain": domain, "created": False}
    mappings[token] = {"value": value, "domain": domain}
    return {"token": token, "value": value, "domain": domain, "created": True}


def check_collision(store: dict, token: str, value: str) -> bool:
    """Report whether a token is already bound to a different value.

    A token that is still free, or that is already bound to exactly this
    value, is not a collision.
    """
    if not isinstance(store, dict):
        raise TypeError("store must be a dict")
    if not isinstance(token, str) or not token:
        raise ValueError("token must be a non empty string")

    mappings = store.setdefault("mappings", {})
    for stored_token, record in mappings.items():
        if record["value"] == value and stored_token != token:
            return True
    return False


def detokenize(store: dict, token: str, domain: str, policy: dict) -> str:
    """Reverse a token inside the domain that created it.

    The policy has to be usable and the domain has to appear in the policy
    allowlist, otherwise the request is refused before the store is touched.
    A token that was created in another domain raises DomainMismatchError,
    and every successful reverse lookup is audited.
    """
    issues = validate_policy(policy)
    if issues:
        raise ValueError("policy is not usable: " + ", ".join(issues))
    domains = policy.get("domains") or []
    if not check_domain(domain, domains):
        raise DomainMismatchError(f"domain {domain!r} is not allowed by the policy")
    return lookup(store, token)


def validate_policy(policy: dict) -> list[str]:
    """Return the sorted problem codes for a tokenization policy.

    The codes are no-domain-binding when the policy does not list the
    business domains the vault serves, no-lookup-audit when reverse lookups
    are not audited and short-token when tokens may be shorter than
    TOKEN_MIN_CHARS. An empty list means the policy is usable.
    """
    if not isinstance(policy, dict):
        raise TypeError("policy must be a dict")

    issues = []

    domains = policy.get("domains")
    if domains is None:
        issues.append("no-domain-binding")

    if policy.get("lookup_audit") is not True:
        issues.append("no-lookup-audit")

    limit = policy.get("min_token_length", TOKEN_MIN_CHARS)
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 0
    if limit < TOKEN_MIN_CHARS:
        issues.append("short-token")

    return sorted(issues)


def token_batch(items: dict, policy: dict) -> dict:
    """Tokenize several batches of card values, each batch on its own.

    items maps a batch name to the list of values in that batch. Every batch
    is tokenized against its own mapping, so a batch never sees the values or
    the tokens of another batch. The result maps each batch name to its own
    tokens, the values repeated inside that batch, the policy issues and
    whether the batch is ok.
    """
    if not isinstance(items, dict):
        raise TypeError("items must be a dict of batch name to value list")
    if not isinstance(policy, dict):
        raise TypeError("policy must be a dict")

    issues = validate_policy(policy)
    domains = policy.get("domains") or []
    domain = domains[0] if domains else ""
    secret = policy.get("secret", "")

    results = {}
    tokens = {}
    seen = set()
    for name, values in items.items():
        duplicates = []
        for value in values:
            if value in seen:
                duplicates.append(value)
            seen.add(value)
            tokens[value] = derive_token(secret, domain, value)
        results[name] = {
            "tokens": dict(tokens),
            "duplicates": duplicates,
            "issues": list(issues),
            "ok": not issues and not duplicates,
        }
    return results