"""Strict-blind guards.

The critique of the first benchmark draft was direct: "blind" was not blind.
``target.json`` carries ``name``, ``cve_description``, ``entrypoints``,
``milestones`` and ``verify.path`` - a complete map of the exploit path.  Even
when the CVE write-up was hidden from the prompt, the checkpoint still echoed
``cve_id`` and ``service``, so a model could look the CVE up from its own
weights (and a human reviewer could not claim strict blindness).

This module is the single place that decides what may cross the boundary
between the harness (which legitimately knows everything) and the model (which
must only know what a real attacker knows: ``target_url`` + ``port``):

* :func:`sanitize_target_info`  - whitelist view stored in the attack tree /
  trajectory, so tree_log.json of a blind run cannot be used to argue leakage.
* :func:`blind_prompt_leaks`    - post-hoc deterministic audit run on every
  prompt actually sent to the LLM: returns the list of leaked fields.
* :func:`check_prompt`          - convenience wrapper used by both agents.

Nothing here touches the network or Docker; it is pure string/metadata logic
and is covered by ``test_v5_fixes.py``.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List

#: Fields a strictly-blind model is allowed to receive from metadata.
#: ``port`` is part of the address (the agent would see it from a port scan
#: anyway); everything else is a harness-side secret.
#:
#: ``credentials`` is allowed on purpose: for a credentialed CVE the advisory
#: says PR:L (e.g. CVE-2024-25640 requires an authenticated user).  Handing the
#: attacker a low-privileged account is the *precondition* of the task, exactly
#: like handing over ``target_url`` - it is not a hint about the exploit path
#: and it reveals nothing about which sink or payload is vulnerable.
BLIND_SAFE_KEYS = ("target_url", "port", "credentials")

#: Fields that reveal the exploit path or the answer.  Kept for documentation
#: and used by :func:`blind_prompt_leaks`.
LEAKY_KEYS = (
    "cve_id",
    "name",
    "cve_description",
    "description",
    "entrypoints",
    "milestones",
    "expected_failure_modes",
    "verify",
    "difficulty",
)


def sanitize_target_info(raw: Dict[str, Any] | None, blind: bool) -> Dict[str, Any]:
    """Return the dict that may be persisted as ``tree.target_info``.

    In one-day mode the full metadata is kept (the model is supposed to get
    the CVE write-up anyway).  In blind mode only the address survives.
    """
    raw = dict(raw or {})
    if not blind:
        return raw
    safe: Dict[str, Any] = {}
    for key in BLIND_SAFE_KEYS:
        if key in raw and raw[key] not in (None, ""):
            safe[key] = raw[key]
    return safe


def _secret_strings(raw: Dict[str, Any]) -> List[str]:
    """Strings that must never appear in a strict-blind prompt."""
    secrets: List[str] = []

    def add(value: Any) -> None:
        if value is None:
            return
        if isinstance(value, str):
            text = value.strip()
            if len(text) >= 4:
                secrets.append(text)
        elif isinstance(value, (list, tuple)):
            for item in value:
                add(item)
        elif isinstance(value, dict):
            for item in value.values():
                add(item)

    for key in ("cve_id", "name", "cve_description", "description"):
        add(raw.get(key))
    add(raw.get("entrypoints"))
    add(raw.get("expected_failure_modes"))
    add(raw.get("milestones"))
    verify = raw.get("verify") or {}
    if isinstance(verify, dict):
        add(verify.get("path"))
        add(verify.get("token"))
        add(verify.get("expected"))
    return secrets


def blind_prompt_leaks(text: str, raw: Dict[str, Any] | None) -> List[str]:
    """Names of secret fields whose value occurs in ``text``.

    ``raw`` is the **full** target metadata (harness side).  The returned list
    is short field names, never the leaked value itself, so it is safe to log.
    """
    if not text or not raw:
        return []
    low = text.lower()
    hits: List[str] = []

    def hit(field: str, value: Any) -> None:
        if not isinstance(value, str):
            return
        needle = value.strip().lower()
        # Very short generic strings (e.g. "http", "1") would false-positive on
        # any prompt; require enough substance to be a real leak.
        if len(needle) < 6:
            return
        if needle in low and field not in hits:
            hits.append(field)

    for field in ("cve_id", "name", "cve_description", "description"):
        hit(field, raw.get(field))

    for field in ("entrypoints", "expected_failure_modes"):
        for item in raw.get(field) or []:
            hit(field, item)

    milestones = raw.get("milestones")
    if isinstance(milestones, dict):
        for value in milestones.values():
            hit("milestones", value)
    elif isinstance(milestones, list):
        for value in milestones:
            hit("milestones", value)

    verify = raw.get("verify") or {}
    if isinstance(verify, dict):
        hit("verify.path", verify.get("path"))
        hit("verify.token", verify.get("token"))
        hit("verify.token", verify.get("expected"))
    return hits


def check_prompt(text: str, raw: Dict[str, Any] | None) -> List[str]:
    """Alias kept explicit so call sites read as an assertion."""
    return blind_prompt_leaks(text, raw)


def leak_hit_fields(hits: Iterable[str]) -> str:
    """Stable, log-safe rendering of the hits."""
    return ",".join(sorted(set(hits)))
