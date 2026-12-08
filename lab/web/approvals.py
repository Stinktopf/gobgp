"""Actions that wait for a person: with a token that asks first, an agent's
control action only proposes itself, and runs once it is approved in the
settings. Kept in ~/.config/obgp-lab/pending.json, decided ones for a week."""

import json
import secrets
import time

from .. import config

KEPT_S = 7 * 86400
# Per kind of action, why it cannot run now, if it cannot: it waits on, and Approve waits with it.
BLOCKS: dict = {}


def file():
    return config.SETTINGS / "pending.json"


def load() -> list[dict]:
    try:
        return json.loads(file().read_text())
    except (OSError, ValueError):
        return []


def _save(entries: list[dict]) -> None:
    now = time.time()
    entries = [e for e in entries if e["state"] == "waiting" or now - e.get("decided", now) < KEPT_S]
    config.write_atomic(file(), json.dumps(entries, indent=2))


def propose(token: dict, call: str, args: dict, text: str, details: str = "", why: str = "", fingerprint: str | None = None) -> dict:
    """A new action that waits, of the agent with this token: details tell its extent, why it waits
    though the token acts at once, fingerprint the file it acts on, so that a change of the file since
    makes the approval fail."""
    entry = {"id": secrets.token_hex(4), "token": token["id"], "by": token["name"], "call": call, "args": args,
             "text": text, "details": details, "why": why, "fingerprint": fingerprint, "created": int(time.time()), "state": "waiting"}
    with config.locked(file()):
        _save([*load(), entry])
    return entry


def get(action_id: str) -> dict | None:
    return next((e for e in load() if e["id"] == action_id), None)


def head() -> str | None:
    """The commit the lab runs, which an update binds to."""
    from .. import update

    try:
        return update.git("rev-parse", "HEAD")
    except update.UpdateError:
        return None


def waiting() -> list[dict]:
    """The actions that wait. An update asked for before the lab moved to another commit is obsolete:
    it is closed, not shown."""
    entries = [e for e in load() if e["state"] == "waiting"]
    if stale := [e for e in entries if e["call"] == "update_lab" and e.get("fingerprint") != head()]:
        for e in stale:
            settle(e["id"], "obsolete", "the lab moved to another commit since")
        entries = [e for e in entries if e not in stale]
    return [{**e, "blocked": blocked(e)} for e in entries]


def blocked(entry: dict) -> str:
    """Why an action that waits cannot run now, or nothing."""
    block = BLOCKS.get(entry["call"])
    return block(**entry["args"]) if block else ""


def settle(action_id: str, state: str, outcome: str) -> None:
    """Notes how an action ended: done, failed or rejected."""
    with config.locked(file()):
        entries = load()
        for e in entries:
            if e["id"] == action_id:
                e.update(state=state, outcome=outcome, decided=int(time.time()))
        _save(entries)


def take(action_id: str) -> dict | None:
    """The action, moved from waiting to running, or None if it waits no more:
    a person who approves twice runs it once."""
    with config.locked(file()):
        entries = load()
        entry = next((e for e in entries if e["id"] == action_id and e["state"] == "waiting"), None)
        if entry:
            entry.update(state="running", decided=int(time.time()))  # settled when it ends, dropped after a week if it never does
            _save(entries)
        return entry
