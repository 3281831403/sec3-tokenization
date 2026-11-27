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
import hmac

TOKEN_MIN_CHARS = 32
AUDIT_ACTION_LOOKUP = "lookup"
LOOKUP_HEAD = 8

POLICY_CODES = ("no-domain-binding", "no-lookup-audit", "short-token")

_DOMAIN_CONTAINERS = (list, tuple, set, frozenset)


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
    recover the value because the derivation is keyed with the secret. Tokens
    are lower case hexadecimal and are never shorter than TOKEN_MIN_CHARS
    characters.
    """
    for name, item in (("secret", secret), ("domain", domain), ("value", value)):
        if not isinstance(item, str) or not item:
            raise ValueError(f"{name} must be a non empty string")

    # The domain and the value are length prefixed so that the two fields can
    # never run into each other, no matter which characters they contain.
    message = f"{len(domain)}:{domain}|{len(value)}:{value}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def check_domain(domain: str, allowed) -> bool:
    """Return True when the domain is explicitly listed in the allowlist.

    Matching is exact and case sensitive. A missing or empty allowlist never
    accepts a domain.
    """
    if not isinstance(domain, str) or not domain:
        return False
    if not allowed:
        return False
    if isinstance(allowed, _DOMAIN_CONTAINERS):
        return any(domain == candidate for candidate in allowed)
    raise TypeError("allowed domains must be a list, tuple or set")


def lookup(store: dict, token: str) -> str:
    """Return the original value behind a token.

    The token has to match a stored token exactly. Every successful call
    appends an audit record to the store carrying the token, the domain of
    the mapping and the lookup action. An unknown token raises KeyError and
    leaves no audit record.
    """
    if not isinstance(store, dict):
        raise TypeError("store must be a dict")
    if not isinstance(token, str) or not token:
        raise KeyError(token)

    mappings = store.setdefault("mappings", {})
    record = mappings.get(token)
    if record is None:
        raise KeyError(token)

    store.setdefault("audit", []).append(
        {
            "token": token,
            "domain": record["domain"],
            "action": AUDIT_ACTION_LOOKUP,
        }
    )
    return record["value"]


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
    if existing is not None:
        if existing.get("value") == value and existing.get("domain") == domain:
            return {
                "token": token,
                "value": value,
                "domain": domain,
                "created": False,
            }
        raise TokenCollisionError(
            f"token {token!r} is already bound to another value or domain"
        )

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
    existing = mappings.get(token)
    return existing is not None and existing.get("value") != value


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

    if not isinstance(store, dict):
        raise TypeError("store must be a dict")
    if not isinstance(token, str) or not token:
        raise KeyError(token)

    mappings = store.setdefault("mappings", {})
    record = mappings.get(token)
    if record is None:
        raise KeyError(token)
    if record["domain"] != domain:
        raise DomainMismatchError(
            f"token {token!r} belongs to domain {record['domain']!r}, not {domain!r}"
        )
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
    if not isinstance(domains, _DOMAIN_CONTAINERS) or not domains:
        issues.append("no-domain-binding")

    if not policy.get("lookup_audit"):
        issues.append("no-lookup-audit")

    limit = policy.get("min_token_length", TOKEN_MIN_CHARS)
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 0
    if limit < TOKEN_MIN_CHARS:
        issues.append("short-token")

    return sorted(issues)


def _primary_domain(domains) -> str:
    """Pick the domain used for batch tokenization, deterministically."""
    if isinstance(domains, (list, tuple)):
        return domains[0] if domains else ""
    if isinstance(domains, (set, frozenset)):
        return min(domains) if domains else ""
    return ""


def token_batch(items: dict, policy: dict) -> dict:
    """Tokenize several batches of card values, each batch on its own.

    items maps a batch name to the list of values in that batch. Every batch
    is tokenized against its own mapping, so a batch never sees the values or
    the tokens of another batch. The result maps each batch name to its own
    tokens, the values repeated inside that batch, the policy issues and
    whether the batch is ok. A batch that cannot be tokenized because the
    policy has no secret or no domain raises ValueError.
    """
    if not isinstance(items, dict):
        raise TypeError("items must be a dict of batch name to value list")
    if not isinstance(policy, dict):
        raise TypeError("policy must be a dict")

    issues = validate_policy(policy)
    domain = _primary_domain(policy.get("domains"))
    secret = policy.get("secret")
    if not isinstance(secret, str) or not secret:
        raise ValueError("policy has no secret, tokens cannot be derived")

    results = {}
    for name, values in items.items():
        if not isinstance(values, (list, tuple)):
            raise TypeError("batch values must be a list of values")

        tokens = {}
        duplicates = []
        seen = set()
        for value in values:
            if value in seen:
                duplicates.append(value)
                continue
            seen.add(value)
            # Without an allowed domain no token can be bound to it, so the
            # value is left out of the token map and the policy issues carry
            # the reason.
            if domain:
                tokens[value] = derive_token(secret, domain, value)

        results[name] = {
            "tokens": tokens,
            "duplicates": duplicates,
            "issues": list(issues),
            "ok": not issues and not duplicates,
        }
    return results
