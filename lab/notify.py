"""Discord messages: a result starts, resumes or ends (finished, failed or
stopped, with its verdict), a search of the simulator ends, the lab
restarts, or its watchdog gives up and later gives the all clear.
An end names the next result, whose start then stays quiet. Pauses a
person made and reboots with nothing queued are not told.

Sent to a Discord webhook, as configured in the settings of the web
interface or with `lab notify`, in ~/.config/obgp-lab/notify.json:

    {"discord": "https://discord.com/api/webhooks/<id>/<token>",
     "lab": "https://lab.example.org:8443"}

The webhook URL is a secret: whoever has it can post to the channel. The
optional address of the lab links the message to the result. A message
that cannot be sent is logged; it never stops an experiment.
"""

import json
import logging
import platform
import re
import time
from datetime import UTC, datetime

import requests

from . import config
from .results import BOOT_WAIT_S

log = logging.getLogger("lab")
WEBHOOK = re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+")
# The colors of the states in the interface: emerald, rose and amber.
COLORS = {"finished": 0x059669, "failed": 0xE11D48, "stopped": 0xD97706, "interrupted": 0xD97706}
STARTED = 0x1E3765  # U of T Blue
BY_HAND = re.compile(r"^the queue was paused$| was put first$")  # interruptions a person caused: not told
HANDOVER_S = 15 * 60  # a start this soon after the end that named it as next is not told again


def file():
    return config.SETTINGS / "notify.json"


def load() -> dict:
    try:
        return json.loads(file().read_text())
    except (OSError, ValueError):
        return {}


def save(settings: dict) -> None:
    if (url := settings.get("discord")) and not WEBHOOK.fullmatch(url):
        raise ValueError("That is not the URL of a Discord webhook.")
    file().parent.mkdir(parents=True, exist_ok=True)
    file().touch(mode=0o600)
    file().chmod(0o600)
    file().write_text(json.dumps(settings, indent=2))


def masked(url: str | None) -> str:
    """A webhook URL without its token, to show."""
    return re.sub(r"/[\w-]+$", "/…", url) if url else ""


def send(embed: dict, mention: bool = False, settings: dict | None = None) -> list[str]:
    """Posts an embed to the webhook; returns the problems."""
    settings = load() if settings is None else settings
    if not (url := settings.get("discord")):
        return []
    body = {
        "username": "OBGP Lab",
        "embeds": [{"footer": {"text": platform.node()}, "timestamp": datetime.now(UTC).isoformat(), **embed}],
        **({"content": "@here", "allowed_mentions": {"parse": ["everyone"]}} if mention else {"allowed_mentions": {"parse": []}}),
    }
    problem = "Discord: rate limited"
    for _ in range(2):  # once more after a rate limit
        try:
            response = requests.post(url, json=body, timeout=10)
            if response.status_code == 429:
                time.sleep(min(float(response.json().get("retry_after", 1)), 10))
                continue
            response.raise_for_status()
            return []
        # Only the kind of error: the messages of requests contain the URL, and with it the token.
        except requests.HTTPError as e:
            problem = f"Discord answered {e.response.status_code}"
        except (requests.ConnectTimeout, requests.ConnectionError) as e:
            # No connection at all, or one that broke after the request went out: then Discord may have posted it.
            if isinstance(e, requests.ConnectTimeout) or any(w in str(e) for w in ("NameResolution", "NewConnectionError", "Failed to establish")):
                problem = f"Discord not reachable ({type(e).__name__})"
            else:
                problem = f"Discord did not answer ({type(e).__name__}), the notification may have arrived"
        except requests.Timeout as e:
            problem = f"Discord did not answer ({type(e).__name__}), the notification may have arrived"
        except (requests.RequestException, ValueError) as e:
            problem = f"Discord not reachable ({type(e).__name__})"
        break
    log.warning("notification: %s", problem)
    return [problem]


def test(settings: dict | None = None) -> list[str]:
    settings = load() if settings is None else settings
    if not settings.get("discord"):
        return ["No webhook to send to."]
    return send({"title": "OBGP Lab", "description": "Notifications arrive here.", "color": STARTED}, settings=settings)


def result_started(dataset) -> None:
    """Tells that a result started or resumed: its runs, when it ends, and
    when the queue behind it does. Without a webhook nothing is estimated."""
    if not load().get("discord"):
        return
    from . import estimate

    if _handed_over(dataset.name) or _by_hand(dataset):
        return
    s = dataset.status
    # A new result has no status yet: the runner writes it once it starts.
    from .cluster import fit

    done, total = s.get("done", 0), s.get("total") or dataset.experiment.runs_total(fit(dataset.experiment).skipped)
    past = _past()
    left = _remaining(dataset, estimate, past)
    lines = [f"{done} of {total} runs done, {total - done} to go" if done else f"{total} runs"]
    if left:
        lines[0] += f", about {_duration(left)}, until {_at(left)}"
    lines += _queue(dataset, left or 0, past)
    embed = {"title": f"{dataset.name} {'resumed' if done else 'started'}", "color": STARTED, "description": "\n".join(lines)}
    if lab := load().get("lab"):
        embed["url"] = f"{lab.rstrip('/')}/results/{dataset.name}"
    send(embed)


def _past():
    from . import estimate

    try:
        return estimate.history()
    except Exception as error:  # the message goes out anyway
        log.warning("no estimate in the notification: %s", error)
        return None


def _remaining(dataset, estimate, past) -> float | None:
    try:
        return estimate.remaining_s(dataset, past) if past is not None else None
    except Exception as error:
        log.warning("no estimate in the notification: %s", error)
        return None


def _at(seconds: float) -> str:
    """A point in time as Discord shows it to each reader: date and time in
    the reader's own time zone, not the server's."""
    return f"<t:{int(time.time() + seconds)}:f>"


def _queue(dataset, before: float, past, ending: bool = False) -> list[str]:
    """The results waiting behind this one, after before seconds of it. At an
    end, the next one on its own line, as its start is not told again."""
    from . import estimate
    from .results import Dataset, queued

    rest = [n for n in queued() if n != dataset.name]
    if not rest:
        return []
    times = []
    for name in rest:
        # A search of the simulator waits in the queue too, without a result to estimate: counted, not timed.
        waiting = Dataset.find(name)
        try:
            times.append(_remaining(waiting, estimate, past) or 0 if waiting is not None else 0)
        except (OSError, ValueError, KeyError):
            times.append(0)
    lines = []
    if ending:
        nxt, first = rest.pop(0), times[0]
        line = f"Next: {nxt}"
        if (found := Dataset.find(nxt)) is not None:
            if runs := _runs_total(found):
                line += f", {runs} runs"
            if first:
                line += f", until {_at(before + first)}"
            _hand_over(nxt)
        lines.append(line)
    if rest:
        total = sum(times)
        more = f"{len(rest)} more queued" + ("" if ending else f", next {rest[0]}")
        lines.append(f"{more}, all done around {_at(before + total)}" if total else more)
    return lines


def _runs_total(dataset) -> int | None:
    try:
        from .cluster import fit

        return dataset.status.get("total") or dataset.experiment.runs_total(fit(dataset.experiment).skipped)
    except Exception:  # noqa: BLE001  the message goes out without the count
        return None


def _handover_file():
    return config.SETTINGS / "notify-next.json"


def _hand_over(name: str) -> None:
    """Notes that an end named this result as next, so that its start stays quiet."""
    try:
        _handover_file().parent.mkdir(parents=True, exist_ok=True)
        _handover_file().write_text(json.dumps({"name": name, "at": time.time()}))
    except OSError as error:
        log.warning("no handover note: %s", error)


def _handed_over(name: str) -> bool:
    try:
        note = json.loads(_handover_file().read_text())
    except (OSError, ValueError):
        return False
    if note.get("name") != name:
        return False
    _handover_file().unlink(missing_ok=True)
    return time.time() - note.get("at", 0) < HANDOVER_S


def _by_hand(dataset) -> bool:
    """Whether a person caused the last interruption, with a pause or by putting another result first."""
    meta = getattr(dataset, "meta", None) or {}
    cause = (meta.get("interruptions") or [{}])[-1].get("cause") or ""
    return bool(BY_HAND.search(cause))


def lab_restarted(reboot: bool, waiting: list[str], error: str | None = None, killed: bool = False) -> None:
    """Tells that the watchdog started the lab again, why, and what it does now.
    A reboot with nothing queued is not told, nor the same message again within HANDOVER_S."""
    if reboot and not waiting:
        return
    text = (f"{platform.node()} rebooted. " if reboot else "The web server was killed without a word, from outside or for its memory. "
            if killed else "The web server had ended. ") + "The watchdog started it again"
    if waiting:
        text += f" and resumes {_listing(waiting)}" + (f", after the host ran {BOOT_WAIT_S // 60} min." if reboot else ".")
    else:
        text += ". Nothing was queued."
    fields = [{"name": "Last log line", "value": f"`{error}`"}] if error else []
    told = config.SETTINGS / "notify-restart.json"
    try:
        last = json.loads(told.read_text())
        if last.get("text") == text and time.time() - last.get("at", 0) < HANDOVER_S:
            return
    except (OSError, ValueError):
        pass
    send({"title": "Lab started again", "description": text, "color": COLORS["stopped"], "fields": fields})
    try:
        told.parent.mkdir(parents=True, exist_ok=True)
        told.write_text(json.dumps({"text": text, "at": time.time()}))
    except OSError as error:
        log.warning("no note of the restart message: %s", error)


def watchdog_gave_up(reason: str, error: str) -> None:
    """Tells that the lab stays off because its web server kept ending."""
    fields = [{"name": "Last log line", "value": f"`{error}`"}] if error else []
    text = (f"{reason} Look at {config.SETTINGS / 'serve.log'} on the host, then start the lab again there with "
            f"`{config.ROOT / 'scripts' / 'start.sh'}`. The watchdog watches on and gives the all clear once the web server answers.")
    send({"title": "Lab stays off", "description": text, "color": COLORS["failed"], "fields": fields}, mention=True)


def watchdog_all_clear(reason: str) -> None:
    """Tells that the web server answers again after the watchdog gave up."""
    text = f"The web server answers again. The watchdog watches again. Before: {reason}"
    send({"title": "Lab runs again", "description": text, "color": COLORS["finished"]})


def result_ended(dataset) -> None:
    """Tells how a result ended, unless it is still queued or running: its
    runs and how they ended, what went wrong, and what the queue does next."""
    if not load().get("discord"):
        return
    s = dataset.status
    state = s.get("state")
    if state not in COLORS or state == "interrupted" and _by_hand(dataset):
        return
    done, total = s.get("done", 0), s.get("total", 0)
    lines = []
    if state == "failed" and s.get("error"):
        lines.append(s["error"][:500])
    took = ""
    try:
        began = datetime.fromisoformat(s.get("began") or s["started"])
        ended = datetime.fromisoformat(s["updated"]) if s.get("updated") else datetime.now(UTC)
        if state == "finished":  # pauses between stops and resumes would count otherwise
            took = f" in {_duration((ended - began).total_seconds())}"
    except (KeyError, ValueError):
        pass
    lines.append(f"{done} of {total} runs{took}" + {"stopped": ", stopped by hand, it continues once resumed",
                                                      "interrupted": ", it goes on by itself"}.get(state, ""))
    if state == "interrupted" and (why := (dataset.meta.get("interruptions") or [{}])[-1].get("cause")):
        lines.append(f"Interrupted: {why}")
    if verdict := ", ".join(filter(None, (_verdict(dataset), _statuses(dataset)))):
        lines.append(verdict)
    try:
        e = dataset.experiment
    except (ValueError, KeyError):
        e = None
    if e and (failed := _failed_checks(dataset, e)):
        lines.append(f"Failed checks, not predicted: {failed}")
    if broken := _properties(dataset):
        lines.append(f"Broken properties, not predicted: {broken}")
    if limit := _host_limit(dataset):
        lines.append(f"Host at its limit: {limit}")
    if state != "interrupted":  # an interruption pauses the queue: nothing follows until it resumes
        lines += _queue(dataset, 0, _past(), ending=True)
    embed = {"title": f"{dataset.name} {state}", "color": COLORS[state], "description": "\n".join(lines)[:4000]}
    if lab := load().get("lab"):
        embed["url"] = f"{lab.rstrip('/')}/results/{dataset.name}"
    send(embed, mention=state == "failed")


def _verdict(dataset) -> str | None:
    """Whether a finished result passed, with why not."""
    from . import problems

    try:
        v = problems.verdict(dataset)
    except (OSError, ValueError, KeyError):  # a summary that cannot be read is left out
        return None
    if v["passed"] is None:
        return None
    return "Passed" if v["passed"] else "Did not pass: " + ", ".join(v["reasons"])


def _properties(dataset) -> str | None:
    """The properties runs broke that the simulator did not predict, by group, with how many runs."""
    from . import problems

    try:
        found = [p for p in problems.broken(dataset) if p["kind"] == "property" and problems.fails(p)]  # not what the simulator predicted or cannot play
    except (OSError, ValueError, KeyError):  # a summary that cannot be read is left out
        return None
    groups: dict[str, set] = {}
    for p in found:
        groups.setdefault(problems.PROPERTIES[p["cause"]], set()).add((p["topology"], p["variant"], p["scenario"], p["run"]))
    return ", ".join(f"{title} {len(runs)} run{'s' * (len(runs) != 1)}" for title, runs in groups.items())[:600] or None


def search_ended(entry: dict) -> None:
    """Tells how a search of the simulator ended: its problems and how many contradict the proof."""
    if not load().get("discord"):
        return
    from . import simulation

    state = entry.get("state")
    color = {"done": COLORS["finished"], "failed": COLORS["failed"], "stopped": COLORS["stopped"]}.get(state)
    if color is None:
        return
    if state == "done":
        found = simulation.problems(entry)
        against = sum(p["proof"] == "contradicts it" for p in found)
        text = f"{len(found)} problems on networks up to {entry.get('routers')} routers" + (f", {against} contradict{'s' * (against == 1)} the proof" if against else "")
    else:
        text = entry.get("error") or "stopped by hand"
    embed = {"title": f"Simulator search {state}", "color": color, "description": text[:4000]}
    if lab := load().get("lab"):
        embed["url"] = f"{lab.rstrip('/')}/simulation/{entry['id']}"
    send(embed, mention=state == "failed")


def check_ended(entry: dict) -> None:
    """Tells how a model check ended: how many configurations held, failed or ran out of time."""
    if not load().get("discord"):
        return
    from . import tla

    state = entry.get("state")
    color = {"done": COLORS["finished"], "failed": COLORS["failed"], "stopped": COLORS["stopped"]}.get(state)
    if color is None:
        return
    ended, expects = tla.summary(entry), bool(entry.get("expect"))
    # Without a line \* expect: no violation was ruled out, so none is unexpected: a check of a case or topology tells
    # what it found, and only a failure or a missed expectation calls everyone.
    words = {"holds": "hold", "expected": "violated as expected", "unexpected": "unexpected" if expects else "violated",
             "time": "out of time", "left": "left"}
    text = ", ".join(f"{n} {'holds' if k == 'holds' and n == 1 else words[k]}" for k, n in ended.items() if n) if state == "done" else entry.get("error") or "stopped by hand"
    embed = {"title": f"Model check {state}", "color": color, "description": f"{tla.title_of(entry)}: {text}"[:4000]}
    if lab := load().get("lab"):
        embed["url"] = f"{lab.rstrip('/')}/model-checks/{entry['id']}"
    send(embed, mention=state == "failed" or (expects and bool(ended.get("unexpected"))))


def _statuses(dataset) -> str | None:
    """How the runs ended, as the run grid marks them, only what occurred and went other than planned."""
    from . import analysis

    try:
        statuses = dataset.statuses()
        metrics = analysis.run_summary(dataset) if any(v == "completed" for v in statuses.values()) else {}
        unforeseen = {(f["topology"], f["variant"], f["scenario"], f["run"]) for f in _unforeseen(dataset)} \
            if "failed" in statuses.values() else set()
    except (OSError, ValueError, KeyError):  # a summary that cannot be read is left out
        return None
    count = {"done": 0, "did not come to rest": 0, "not measured": 0, "failed a check as predicted": 0, "failed a check": 0, "ended in an error": 0}
    for key, status in statuses.items():
        if status == "completed":
            rest = analysis.rested(dataset.run(key), metrics.get(str(key)))
            count["done" if rest else "did not come to rest" if rest is False else "not measured"] += 1
        elif status == "timeout":
            count["did not come to rest"] += 1
        elif status == "failed":  # the runner marks every failed check, the simulator may have predicted it
            seen = (key.topology, key.variant, key.scenario, key.index) in unforeseen
            count["failed a check" if seen else "failed a check as predicted"] += 1
        elif status == "error":
            count["ended in an error"] += 1
    # Runs that came to rest are the rule: the count of all runs says them already.
    return ", ".join(f"{n} {what}" for what, n in count.items() if n and what != "done") or None


def _duration(seconds: float) -> str:
    minutes = round(seconds / 60)
    return f"{minutes // 60} h {minutes % 60:02d} min" if minutes >= 60 else f"{max(1, minutes)} min"


def _listing(names: list[str], most: int = 4) -> str:
    shown = ", ".join(names[:most])
    return f"{shown}, … ({len(names)})" if len(names) > most else shown


def _unforeseen(dataset) -> list[dict]:
    """The failed checks the simulator did not predict, or could not judge."""
    from . import analysis, problems
    from .results import RunKey

    return [f for f in analysis.failed_checks(dataset)
            if problems.check_predicted(dataset, RunKey(f["topology"], f["variant"], f["scenario"], f["run"]), f.get("key")) is not True]


def _failed_checks(dataset, experiment) -> str | None:
    """Per variant, the runs in which a check failed that the simulator did not predict, and the first problem."""
    try:
        failed = _unforeseen(dataset)
    except (OSError, ValueError, KeyError):  # a summary that cannot be read is left out
        return None
    lines = []
    for v in experiment.variants:
        mine = [f for f in failed if f["variant"] == v.name]
        if mine:
            runs = len({(f["topology"], f["scenario"], f["run"]) for f in mine})
            first = mine[0]
            lines.append(f"`{v.name}` {runs} run{'s' * (runs != 1)}, {first['problems'][0][:80]}")
    return ", ".join(lines)[:600] or None


def _host_limit(dataset) -> str | None:
    """As the result page says it: where the host was at its limit or the
    routers sampled far less often than set, and whether oscillation caused it."""
    from . import analysis

    try:
        m = analysis.integrity(dataset)
    except (OSError, ValueError, KeyError):  # a summary that cannot be read is left out
        return None
    lines = []
    if m["busy"]:
        w = m["busy"][0]
        lines.append(f"Up to {100 * w['cpu']:.0f} % of the CPUs in {w['topology']}, {w['scenario']}, `{w['variant']}`.")
    if m["slow"]:
        w = m["slow"][0]
        lines.append(f"Sampled down to {w['hz']:g} of {m['set']:g} Hz in {w['topology']}, {w['scenario']}, `{w['variant']}`, "
                     f"times there exact to about {1 / w['hz']:.1f} s.")
    if not lines:
        return None
    if cause := sorted({x["variant"] for x in m["busy"] + m["slow"] if x["oscillating"]}):
        lines.append(f"{', '.join(f'`{v}`' for v in cause)} oscillated there.")
    return " ".join(lines)[:600]
