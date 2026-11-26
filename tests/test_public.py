"""Public tests for the tokenization vault."""

import importlib.util
import sys
from pathlib import Path

# The package directory is named tokenize, which collides with the standard
# library module of the same name, so the tests load it under a local alias.
_PACKAGE = Path(__file__).resolve().parents[1] / "src" / "tokenize"
_SPEC = importlib.util.spec_from_file_location(
    "tokenvault",
    _PACKAGE / "__init__.py",
    submodule_search_locations=[str(_PACKAGE)],
)
_MODULE = importlib.util.module_from_spec(_SPEC)
sys.modules["tokenvault"] = _MODULE
_SPEC.loader.exec_module(_MODULE)

from tokenvault import (  # noqa: E402
    check_collision,
    derive_token,
    lookup,
    store_mapping,
    token_batch,
)

SECRET = "vault-secret-2026"
CARD = "4111111111111111"


def _new_store():
    return {"mappings": {}, "audit": []}


def test_tokens_are_stable_and_long_enough():
    first = derive_token(SECRET, "payments", CARD)
    second = derive_token(SECRET, "payments", CARD)
    assert first == second
    assert derive_token(SECRET, "payments", "4111111111111112") != first
    assert len(first) >= 32
    assert set(first) <= set("0123456789abcdef")


def test_tokens_are_bound_to_their_domain():
    payments = derive_token(SECRET, "payments", CARD)
    marketing = derive_token(SECRET, "marketing", CARD)
    assert payments != marketing


def test_taken_token_with_another_value_is_a_collision():
    store = _new_store()
    store_mapping(store, "tok-0001", CARD, "payments")
    assert check_collision(store, "tok-0001", "5500000000000004") is True
    assert check_collision(store, "tok-0002", CARD) is False


def test_lookup_returns_value_and_writes_audit():
    store = _new_store()
    token = derive_token(SECRET, "payments", CARD)
    store_mapping(store, token, CARD, "payments")
    assert lookup(store, token) == CARD
    assert len(store["audit"]) == 1
    assert store["audit"][0]["token"] == token
    assert store["audit"][0]["action"] == "lookup"


def test_batches_are_tokenized_independently():
    policy = {
        "secret": SECRET,
        "domains": ["payments"],
        "lookup_audit": True,
        "min_token_length": 32,
    }
    result = token_batch(
        {"first": [CARD], "second": ["5500000000000004"]}, policy
    )
    assert set(result["first"]["tokens"]) == {CARD}
    assert set(result["second"]["tokens"]) == {"5500000000000004"}
    assert result["second"]["duplicates"] == []