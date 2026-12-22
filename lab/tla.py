"""Model checks with TLC: a TLA+ specification and its configurations, given by
an agent over MCP, checked in the lab's queue one configuration after another,
at the lowest priority on the CPUs the lab may use. The lab holds no
specification of its own: what a check gets stays in the settings of this host,
beside the searches, and goes into no result, archive or release."""

import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import string
import subprocess
import threading
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from . import config, host, simulate, simulation
from .config import write_atomic
from .results import queue_file, queued

TLC_VERSION = "1.7.4"
TLC_URL = f"https://github.com/tlaplus/tlaplus/releases/download/v{TLC_VERSION}/tla2tools.jar"
TLC_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
JAVA_IMAGE = "eclipse-temurin:21-jre"
LAB_JAVA_IMAGE = "obgp-lab/java:21"  # the lab's own name for it: uninstall removes this name, never the shared one

NAME = re.compile(r"^((cfg/)?[A-Za-z0-9_][A-Za-z0-9_-]{0,63}\.(tla|cfg)|networks/[A-Za-z0-9_][A-Za-z0-9_-]{0,63}\.json|(network|bgp)\.(tla|cfg)\.in)$")  # never a leading -: TLC would read an option
NETWORK = re.compile(r"^\\\*\s*network:\s*([A-Za-z0-9_][A-Za-z0-9_-]{0,63})\s*$", re.M)  # \* network: gr5 draws networks/gr5.json
MAX_ROUTERS = 16
MAX_BYTES = 2_000_000  # all files of a check together
MAX_FILES = 400
HOURS = 4.0            # per configuration, by default
MAX_HOURS = 48.0
HEAP_MAX_MB = 65536

_lock = threading.Lock()
_entry_lock = threading.Lock()


def folder() -> Path:
    return config.SETTINGS / "tla" / "checks"


def container_name(check_id: str) -> str:
    return f"obgp-lab-tla-{check_id}"


def out_path(check_id: str, cfg: str) -> Path:
    """TLC's output for one configuration."""
    return _dir(check_id) / "out" / (cfg.removeprefix("cfg/").removesuffix(".cfg") + ".log")


def worker_log(check_id: str) -> Path:
    """What the worker that runs a check wrote, errors of the lab included."""
    _dir(check_id)
    return folder() / f"{check_id}.log"


def _dir(check_id: str) -> Path:
    if not (check_id.isascii() and check_id.isdigit()):
        raise LookupError(f"No model check {check_id}.")
    return folder() / check_id


def queue_name(check_id: str) -> str:
    """The name of a check in the lab's queue, beside the results and searches."""
    return f"tla:{check_id}"


@contextlib.contextmanager
def _exclusive():
    folder().mkdir(parents=True, exist_ok=True)
    with _lock, open(folder() / ".lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def _read(check_id: str) -> dict:
    try:
        return json.loads((_dir(check_id) / "check.json").read_text())
    except (OSError, ValueError):
        raise LookupError(f"No model check {check_id}.") from None


def _change(check_id: str, how) -> dict:
    """Changes an entry under a lock, how returns the changes or None for none."""
    with _entry_lock, open(folder() / ".entries.lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        entry = _read(check_id)
        if changes := how(entry):
            entry = {**entry, **changes}
            write_atomic(_dir(check_id) / "check.json", json.dumps(entry, indent=1))
        return entry


def _update(check_id: str, **changes) -> dict:
    return _change(check_id, lambda _: changes)


def validate(files: dict[str, str], spec: str, configs: list[str]) -> list[str]:
    """The configurations a check runs, or ValueError: names as NAME allows, the
    specification and every configuration among the files, within the limits."""
    if not files:
        raise ValueError("A check needs files: a specification and its configurations.")
    if len(files) > MAX_FILES:
        raise ValueError(f"At most {MAX_FILES} files.")
    if bad := sorted(n for n in files if not NAME.match(n)):
        raise ValueError("Names are letters, digits, - and _, ending in .tla or .cfg, configurations also under cfg/, "
                         f"networks as .json under networks/, templates network.tla.in, network.cfg.in, bgp.tla.in and bgp.cfg.in: {', '.join(bad[:5])}.")
    if sum(len(t.encode()) for t in files.values()) > MAX_BYTES:
        raise ValueError(f"The files are larger than {MAX_BYTES // 1_000_000} MB together.")
    if f"{spec}.tla" not in files:
        raise ValueError(f"The specification {spec}.tla is not among the files.")
    configs = configs or sorted(n for n in files if n.endswith(".cfg"))
    if not configs:
        raise ValueError("No configuration among the files.")
    if missing := [c for c in configs if c not in files or not c.endswith(".cfg")]:
        raise ValueError(f"No configuration {', '.join(missing[:5])} among the files.")
    stems = [c.removeprefix("cfg/") for c in configs]
    if twice := sorted({c for c in configs if stems.count(c.removeprefix("cfg/")) > 1}):
        raise ValueError(f"Configurations with the same name in and outside cfg/: {', '.join(twice[:5])}.")
    for c in configs:
        if (m := SPEC.search(files[c])) and f"{m[1]}.tla" not in files:
            raise ValueError(f"{c} names the module {m[1]}, but {m[1]}.tla is not among the files.")
        if (m := NETWORK.search(files[c])) and f"networks/{m[1]}.json" not in files:
            raise ValueError(f"{c} names the network {m[1]}, but networks/{m[1]}.json is not among the files.")
    for name in sorted(n for n in files if n.startswith("networks/")):
        try:
            network_view(json.loads(files[name]))
        except (ValueError, TypeError, KeyError, IndexError) as e:
            raise ValueError(f"{name} is no network the lab can draw: {e}") from None
    return configs


def network_view(inst: dict) -> dict:
    """A network in the simulator's instance format as the lab draws a topology: routers named by names (else r0, r1
    and so on), relations from customers ([provider, customer]) and peers, the links of up events dashed, as they come
    up later, and one line of facts. ValueError for what is no such network."""
    from . import simulate

    if not isinstance(inst, dict):
        raise ValueError("not a JSON object")
    n = inst.get("routers")
    if not isinstance(n, int) or not 1 <= n <= MAX_ROUTERS:
        raise ValueError(f"routers is a number from 1 to {MAX_ROUTERS}")
    pair = lambda v: isinstance(v, list) and len(v) == 2 and all(isinstance(x, int) and 0 <= x < n for x in v) and v[0] != v[1]
    links = inst.get("links")
    if not isinstance(links, list) or not all(pair(link) for link in links):
        raise ValueError("links are pairs of two different routers")
    linked = {frozenset(link) for link in links}
    for key in ("customers", "peers"):
        if not isinstance(inst.get(key, []), list) or not all(pair(v) and frozenset(v) in linked for v in inst.get(key, [])):
            raise ValueError(f"{key} are pairs of linked routers")
    origin = inst.get("origin", 0)
    if not isinstance(origin, int) or not 0 <= origin < n:
        raise ValueError("origin is one of the routers")
    names = inst.get("names") or [simulate.router_name(i) for i in range(n)]
    if (not isinstance(names, list) or len(names) != n or len(set(names)) != n
            or not all(isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,16}", x) for x in names)):
        raise ValueError("names are one distinct name per router, letters, digits, - and _")
    events = inst.get("events", [])
    if not isinstance(events, list) or not all(isinstance(e, dict) and isinstance(e.get("kind"), str) for e in events):
        raise ValueError("events are objects with a kind")
    topology, _ = simulate.from_instance({**inst, "events": []})
    rename = {simulate.router_name(i): names[i] for i in range(n)}
    topology["routers"] = {rename[k]: {**r, "neighbors": [{**m, "name": rename[m["name"]]} for m in r["neighbors"]]}
                           for k, r in topology["routers"].items()}
    topology["roles"] = {"origins": [names[origin]]}
    if inst.get("customers"):  # providers above their customers, each level ordered by its providers to cross little
        providers = {i: [p for p, c in inst["customers"] if c == i] for i in range(n)}
        depth: dict[int, int] = {}

        def level(i: int, seen: frozenset = frozenset()) -> int:
            if i in seen:
                raise ValueError("customers form a cycle of providers")
            if i not in depth:
                depth[i] = 1 + max((level(p, seen | {i}) for p in providers[i]), default=-1)
            return depth[i]
        for i in range(n):
            level(i)
        x: dict[int, float] = {}
        for d in range(max(depth.values()) + 1):
            row = sorted((i for i in range(n) if depth[i] == d),
                         key=lambda i: (sum(x[p] for p in providers[i]) / len(providers[i]) if providers[i] else 0, names[i]))
            for k, i in enumerate(row):
                x[i] = (k - (len(row) - 1) / 2) * 120
        for i in range(n):
            topology["routers"][names[i]]["position"] = {"x": x[i], "y": depth[i] * 100}
    later = [[names[e["from"]], names[e["to"]]] for e in events
             if e["kind"] == "up" and pair([e.get("from", 0), e.get("to", 0)]) and frozenset((e.get("from", 0), e.get("to", 0))) in linked]
    changes = [e["kind"] for e in events if e["kind"] in ("withdraw", "announce")]
    prefs = len({x.get("to") for x in inst.get("sessions") or [] if x.get("local_pref")})
    policy = ("Gao-Rexford relations" if inst.get("customers") or inst.get("peers") else "") + \
             (" and " if prefs and (inst.get("customers") or inst.get("peers")) else "") + \
             (f"local preference at {prefs} router{'s' if prefs > 1 else ''}" if prefs else "")
    facts = [f"{n} routers", policy or "no policies",
             f"origin {names[origin]}"]
    if len(changes) > 3:
        facts.append(f"the origin withdraws and announces again in turn, {len(changes)} changes")
    elif changes:
        words = [("withdraws" if k == "withdraw" else "announces") + (" again" if i else "") for i, k in enumerate(changes)]
        facts.append("the origin " + (", ".join(words[:-1]) + " and " if len(words) > 1 else "") + words[-1])
    facts += [f"the dashed link {a} to {b} comes up later" for a, b in later]
    return {"topology": topology, "later": later, "facts": ", ".join(facts) + "."}


def networks(check_id: str, configs: list[str]) -> dict[str, dict]:
    """The networks the configurations name with a line \\* network: name, as network_view draws them, by configuration.
    The files are listed once and each network read once: a check has hundreds of configurations."""
    names, spec, views, out = set(files(check_id)), _dir(check_id) / "spec", {}, {}
    for cfg in configs:
        if cfg not in names or not (m := NETWORK.search((spec / cfg).read_text())) or f"networks/{m[1]}.json" not in names:
            continue
        if m[1] not in views:
            try:
                views[m[1]] = {"name": m[1], **network_view(json.loads((spec / f"networks/{m[1]}.json").read_text()))}
            except (ValueError, TypeError, KeyError, IndexError):
                views[m[1]] = None  # checked at the start, so only a file changed by hand
        if views[m[1]]:
            out[cfg] = views[m[1]]
    return out


def network(check_id: str, cfg: str) -> dict | None:
    """The network one configuration names, or None."""
    return networks(check_id, [cfg]).get(cfg)


EXPECT = re.compile(r"^\\\*\s*expect:\s*(\w+)\s+violated\s*$", re.M)
TEMPORAL = "Temporal"  # \* expect: Temporal violated: TLC names no temporal property it finds violated


# A finding of the simulator checked in every order. The lab knows no constant of the specification: a check that
# brings network.tla.in and network.cfg.in says how a network fills them, with ${name}, ${routers}, ${origin},
# ${links}, ${customers}, ${new}, ${gr}, ${flaps}, ${per_neighbor} and ${pruning} in TLA+'s own notation.
TEMPLATES = ("network.tla.in", "network.cfg.in")
# BGP as a contrast, a module of its own with local preference: bgp.tla.in and bgp.cfg.in, with ${prefs} beside the above.
BGP_TEMPLATES = ("bgp.tla.in", "bgp.cfg.in")
MODEL_PRUNING = {"obgp-np": "none", "obgp-sp": "soft", "obgp-hp": "hard", "obgp-rp": "refresh"}
MODEL_MODES = tuple(m for m in simulation.MODES if m == "bgp" or m.removesuffix("-pn") in MODEL_PRUNING)  # in the lab's order
SESSION_KEYS = {"from", "to", "local_pref"}  # what a session may set for the model
MAX_MODEL_ROUTERS = 7
# What a model of one prefix takes from an instance. AS numbers and router IDs are left out: the model breaks
# ties by the routers' numbers.
MODEL_KEYS = {"family", "seed", "routers", "origin", "links", "customers", "peers", "events", "asns", "router_ids", "names"}


def model_modes(modes: list[str]) -> list[str]:
    """The modes of a finding the model has, in the lab's order: BGP, and each mode of OBGP with its pair of the other
    table mode. NS-BGP the model does not have."""
    base = {m.removesuffix("-pn") for m in modes if m in MODEL_MODES and m != "bgp"}
    return [m for m in MODEL_MODES if (m == "bgp" and "bgp" in modes) or (m != "bgp" and m.removesuffix("-pn") in base)]


def _tla_set(items) -> str:
    return "{" + ",".join(items) + "}"


def model_network(inst: dict) -> dict:
    """What the templates get from a network, routers numbered from 1, or ValueError with what the model cannot take:
    one prefix, Gao-Rexford relations or none, local preference per session, at most one link that comes up at rest
    after being down from the start, and the origin withdrawing and announcing again before that. OBGP's model leaves
    local preference out: it picks only the path a router forwards on among those admitted, the messages are the same.
    Link costs count only within an AS, one router per AS has none."""
    sessions = inst.get("sessions") or []
    plain = all(set(x) <= SESSION_KEYS for x in sessions)
    costs = inst.get("as") is None  # the model has one router per AS: costs between ASes count for nothing
    reasons = [f"{k.replace('_', ' ')}" for k in sorted(inst) if k not in MODEL_KEYS and inst[k] not in (None, [], {}, "", 0, False)
               and not (k == "sessions" and plain) and not (k == "costs" and costs)]
    if reasons:
        raise ValueError(f"The model has no {', '.join(reasons)}.")
    n = inst.get("routers")
    if not isinstance(n, int) or not 2 <= n <= MAX_MODEL_ROUTERS:
        raise ValueError(f"The model takes 2 to {MAX_MODEL_ROUTERS} routers.")
    pair = lambda a, b: f"<<{a + 1},{b + 1}>>"
    links = [tuple(map(int, link)) for link in inst.get("links") or []]
    new, flaps, down = None, 0, None
    for e in inst.get("events") or []:
        kind, after = e.get("kind"), e.get("after", 0)
        if kind == "down" and after == simulate.BEFORE and down is None:
            down = (e.get("from"), e.get("to"))
        elif kind == "up" and after == simulate.QUIET and down is not None and {e.get("from"), e.get("to")} == set(down) and new is None:
            new = down
        elif kind in ("withdraw", "announce") and new is None and kind == ("withdraw", "announce")[flaps % 2]:
            flaps += 1
        else:
            raise ValueError("The model has only a link down from the start that comes up once at rest, and before "
                             "that the origin withdrawing and announcing again in turn.")
    if down is not None and new is None:
        raise ValueError("The model has no link that stays down.")
    rest = [link for link in links if new is None or set(link) != set(new)]
    gr = bool(inst.get("customers") or inst.get("peers"))
    return {"routers": _tla_set(str(i + 1) for i in range(n)), "origin": str(inst.get("origin", 0) + 1),
            "links": _tla_set(pair(a, b) for a, b in rest), "new": _tla_set([pair(*new)] if new else []),
            "customers": _tla_set(pair(c, p) for p, c in inst.get("customers") or []),
            "gr": "TRUE" if gr else "FALSE", "flaps": str(flaps),
            "prefs": _tla_set(f"<<{x['from'] + 1},{x['to'] + 1},{x['local_pref']}>>" for x in sessions if x.get("local_pref"))}


def spec_source() -> str | None:
    """The newest check that brings both templates: a finding is checked with its specification."""
    for entry in checks():
        if all(t in files(entry["id"]) for t in TEMPLATES):
            return entry["id"]
    return None


def for_case(search_id: str, case_id: int) -> list[dict]:
    """The checks of a finding, the newest first."""
    return [c for c in checks() if c.get("source", {}).get("search") == search_id and c["source"].get("case") == case_id]


def from_case(search_id: str, case_id: int, hours: float = HOURS, by: str | None = None) -> str:
    """Queues a check of a finding in every order: its network fills the templates of the newest check that has
    them, once per mode of the finding the model has and its pair, with that check's other modules. A case with a
    check gets that one."""
    src = spec_source()
    if src is None:
        raise ValueError("No model check brings network.tla.in and network.cfg.in: upload a specification with them first.")
    found = simulation.case_of(simulation.search(search_id), case_id)
    if found is None:
        raise LookupError(f"No case {case_id} in search {search_id}.")
    case_id = found["case"]["id"]  # a finding of the case names it as well
    if existing := for_case(search_id, case_id):
        return existing[0]["id"]
    seen = {m: [found["case"]["kind"]] for m in found["case"]["per_mode"]}
    return _from_instance(src, found["case"]["instance"], f"case{case_id}", found["case"]["modes"], hours, by,
                          {"search": search_id, "case": case_id, "spec": src}, [f"r{i}" for i in range(found["case"]["instance"]["routers"])], seen)


SHOWS = re.compile(r"^\\\*\s*shows:\s*([a-z-]+)\s+(\w+)\s*$", re.M)  # \* shows: no-convergence Temporal


def _expected(kinds: list[str], cfg: str) -> str:
    """The line \\* expect: of a configuration for the kinds of problem the simulator saw, by the template's lines
    \\* shows:, no-convergence first. Empty where it saw none the template maps."""
    shows = dict(SHOWS.findall(cfg))
    for kind in sorted(kinds, key=lambda k: k != "no-convergence"):
        if kind in shows:
            return f"\\* expect: {shows[kind]} violated\n"
    return ""


def from_topology(topology: str, hours: float = HOURS, by: str | None = None) -> str:
    """Queues a check of a topology of the lab in every order, its origin announcing once, as from_case does for a
    finding, in every mode the model has. A topology with a check gets that one."""
    from . import scenario as scenarios
    from . import topology as topologies

    src = spec_source()
    if src is None:
        raise ValueError("No model check brings network.tla.in and network.cfg.in: upload a specification with them first.")
    if existing := [c for c in checks() if (c.get("source") or {}).get("topology") == topology]:
        return existing[0]["id"]
    t = topologies.load(topology)
    once = scenarios.parse({"name": "model", "steps": [{"announce": {"rate": 1, "for": 1, "lifetime": 86400, "jitter": 0, "max_active": 1}},
                                                       {"until_stable": {"timeout": 120}}]})
    try:
        parts = simulate.to_instances(t, once)
    except simulate.Unsupported as e:
        raise ValueError(f"The simulator cannot play {topology}: {', '.join(e.reasons)}.") from None
    if len(parts) != 1:
        raise ValueError(f"The model has one origin, {topology} has {len(parts)}.")
    inst = parts[0][1]
    # What the simulator sees in its orders, with one table and with one per neighbor: the check expects it.
    played = {}
    with contextlib.suppress(simulate.Unsupported, RuntimeError, ValueError, OSError):
        played = {**simulate.run(inst, len(simulation.SEEDS)),
                  **{simulate.per_neighbor(m): o for m, o in simulate.run(inst, len(simulation.SEEDS), per_neighbor=True).items()}}
    seen = {m: [k for k in o.get("findings") or {} if not k.startswith("transient")] for m, o in played.items()} if played else None
    simulator = {m: {"orders": o["runs"], "findings": o.get("findings") or {}} for m, o in played.items() if m in MODEL_MODES}
    return _from_instance(src, inst, topology, list(MODEL_MODES), hours, by,
                          {"topology": topology, "spec": src, **({"simulator": simulator} if simulator else {})}, list(t["routers"]), seen)


def _from_instance(src: str, inst: dict, name: str, modes: list[str], hours: float, by: str | None, source: dict,
                   names: list[str], seen: dict[str, list[str]] | None = None) -> str:
    """A check of one network in the modes the model has: the templates of check src filled once per mode, BGP's with
    its own module where src brings them, with src's other modules. name names the network as the lab does, its
    definitions in TLA+ take it with _ for what TLA+ does not allow in a name. seen, per mode the kinds of problem the
    simulator saw, sets what each configuration expects, by the lines \\* shows: kind Property of the templates: a
    verdict the simulator does not share is unexpected. Without seen nothing is expected."""
    ident = re.sub(r"[^A-Za-z0-9_]", "_", name)
    bgp = all(t in files(src) for t in BGP_TEMPLATES)
    asked, modes = modes, [m for m in model_modes(modes) if m != "bgp" or bgp]
    if not modes:
        raise ValueError(f"The model has none of the modes {', '.join(asked)}.")
    values = model_network(inst)
    spec = check(src)["spec"]
    tla_in, cfg_in = (string.Template(file_text(src, t)) for t in TEMPLATES)
    got = {n: file_text(src, n) for n in files(src) if n.endswith(".tla") and n != f"{spec}.tla"}
    try:
        got[f"{spec}.tla"] = tla_in.substitute(values, name=ident, per_neighbor="FALSE", pruning="none")
        for m in modes:
            if m == "bgp":
                b_tla, b_cfg = (string.Template(file_text(src, t)) for t in BGP_TEMPLATES)
                module = SPEC_NAME.search(b_tla.template)
                got[f"{module[1] if module else 'BGPMC'}.tla"] = b_tla.substitute(values, name=ident)
                text = b_cfg.substitute(values, name=ident)
            else:
                text = cfg_in.substitute(values, name=ident, per_neighbor="TRUE" if m.endswith("-pn") else "FALSE",
                                         pruning=MODEL_PRUNING[m.removesuffix("-pn")])
            expect = _expected((seen or {}).get(m, []), text) if seen is not None else ""
            got[f"cfg/{name}-{m}.cfg"] = text.rstrip("\n") + f"\n\\* network: {name}\n\\* mode: {m}\n" + expect
    except (KeyError, ValueError) as e:
        raise ValueError(f"The templates of check {src} name what a network does not give: {e}.") from None
    # Sessions with local preference too: the simulator replays BGP with them, and the lab plays them.
    net = {k: v for k, v in inst.items() if k in (MODEL_KEYS | {"sessions"}) - {"family", "seed", "asns", "router_ids"} and (v or k != "sessions")}
    # The routers' names as the simulator's map or the topology writes them, the specification's numbers beside them.
    got[f"networks/{name}.json"] = json.dumps({**net, "names": names, "numbers": list(range(1, inst["routers"] + 1))}, indent=1)
    return start(got, spec, sorted(n for n in got if n.endswith(".cfg")), hours, by=by, source=source)


_TITLES: dict[str, str] = {}  # by check id: its files do not change


def _named(items: list[str], one: str) -> str:
    """Up to two items by name, more counted."""
    if len(items) <= 2:
        return " and ".join(items)
    return f"{len(items)} {one}s"


def title_of(entry: dict) -> str:
    """What a check's pages call it, one scheme for every check: the networks its configurations name, else their
    count, in the modes they check. Up to two of each by name, more counted."""
    if (got := _TITLES.get(entry["id"])) is not None:
        return got
    nets, modes, rank = set(), set(), {m: i for i, m in enumerate(MODEL_MODES)}
    for cfg in entry.get("configs") or []:
        try:
            text = (_dir(entry["id"]) / "spec" / cfg).read_text()
        except OSError:
            continue
        if m := NETWORK.search(text):
            nets.add(m[1])
        elif _named_mode(cfg):
            nets.add(topology_of(cfg))
        if m := MODE.search(text) or _named_mode(cfg):
            modes.add(m if isinstance(m, str) else m[1])
    n, case = len(entry.get("configs") or []), (entry.get("source") or {}).get("case")
    from . import topology as topologies

    what = f"Case {case}" if case is not None else _named(sorted(topologies.display(x) for x in nets), "network") if nets else f"{n} configuration{'s' if n != 1 else ''}"
    how = _named(sorted(modes, key=lambda m: (rank.get(m, len(rank)), m)), "mode")
    got = _TITLES[entry["id"]] = what + (f" in {how}" if how else "")
    return got


def config_parts(check_id: str, cfg: str) -> tuple[str, str, str]:
    """A configuration as the lab names it: its network, the lab's mode, and what its name says beyond them. The mode
    empty where the configuration names none, the rest then its whole name."""
    name = cfg.removeprefix("cfg/").removesuffix(".cfg")
    mode, parts = mode_of(check_id, cfg), name.split("-")
    if _named_mode(cfg):
        return parts[0], mode, "-".join(parts[3:])
    try:
        net = m[1] if (m := NETWORK.search((_dir(check_id) / "spec" / cfg).read_text())) else ""
    except OSError:
        net = ""
    return net, mode, "" if mode else name


def config_label(check_id: str, cfg: str) -> str:
    """A configuration in words, network, mode and the rest of its name, for titles and links."""
    from . import topology as topologies

    net, mode, rest = config_parts(check_id, cfg)
    return ", ".join(p for p in (topologies.display(net) if net else "", mode, rest) if p)


def expectations(files: dict[str, str], configs: list[str]) -> dict[str, str]:
    """The violation each configuration expects, from a comment line such as \\* expect: Inv violated."""
    return {c: m[1] for c in configs if (m := EXPECT.search(files.get(c, "")))}


def outcome(result: dict | None, expected: str | None) -> str | None:
    """holds, expected (the violation the configuration expects), unexpected (another violation, an error, or no
    violation where one was expected), time, or None without a verdict."""
    if not result or not result.get("verdict"):
        return None
    if result["verdict"] == "time":
        return "time"
    if result["verdict"] == "ok":
        return "unexpected" if expected else "holds"
    error = (result.get("error") or "").removeprefix("Error: ")  # as TLC prints it
    if expected == TEMPORAL:
        return "expected" if error.startswith("Temporal properties were violated") else "unexpected"
    return "expected" if expected and re.search(rf"\b{re.escape(expected)}\b is violated", error) else "unexpected"


def from_zip(data: bytes) -> dict[str, str]:
    """The .tla, .cfg and network .json files of a ZIP, a common top folder left out. Other files are skipped."""
    import io
    import zipfile

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError("The upload is not a ZIP.") from None
    names = [i.filename for i in archive.infolist() if not i.is_dir() and i.filename.endswith((".tla", ".cfg", ".json"))
             and not i.filename.startswith("__MACOSX/") and not i.filename.rsplit("/", 1)[-1].startswith("._")]
    tops = {n.split("/", 1)[0] for n in names}
    top = f"{tops.pop()}/" if len(tops) == 1 and all("/" in n for n in names) else ""
    keep = {n: n.removeprefix(top) for n in names if NAME.match(n.removeprefix(top))}  # files in other folders are skipped
    if sum(i.file_size for i in archive.infolist() if i.filename in keep) > MAX_BYTES:
        raise ValueError(f"The files are larger than {MAX_BYTES // 1_000_000} MB together.")
    try:
        return {name: archive.read(n).decode("utf-8", errors="replace") for n, name in keep.items()}
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, OSError) as e:
        raise ValueError(f"The ZIP cannot be read: {e}") from None


def start(files: dict[str, str], spec: str = "MC", configs: list[str] | None = None, hours: float = HOURS,
          by: str | None = None, source: dict | None = None) -> str:
    """Keeps the files and queues the check: it runs when nothing runs before it,
    as a search of the simulator does."""
    configs = validate(files, spec, configs or [])
    if not 0 < hours <= MAX_HOURS:
        raise ValueError(f"Hours per configuration are more than 0 and at most {MAX_HOURS:g}.")
    with _exclusive():
        now = datetime.now(UTC)
        check_id = now.strftime("%Y%m%d%H%M%S%f")
        d = _dir(check_id)
        for name, text in files.items():
            (d / "spec" / name).parent.mkdir(parents=True, exist_ok=True)
            (d / "spec" / name).write_text(text)
        entry = {"id": check_id, "started": now.isoformat(timespec="seconds"), "by": by, "spec": spec,
                 "configs": configs, "hours": hours, "state": "queued", "results": {}, "expect": expectations(files, configs),
                 "fingerprint": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()[:16],
                 **({"source": source} if source else {})}
        write_atomic(d / "check.json", json.dumps(entry, indent=1))
        queue_file().parent.mkdir(parents=True, exist_ok=True)
        write_atomic(queue_file(), json.dumps(queued() + [queue_name(check_id)]))
    return check_id


def _alive(entry: dict) -> dict:
    """A check runs while the process that runs it does, else it is queued again
    while in the queue, at most simulation.DEATHS times, as a search."""
    if entry.get("state") != "running" or simulation.same_process(entry.get("pid"), entry.get("born")):
        return entry
    _kill(entry)
    waiting = queue_name(entry["id"]) in queued()

    def how(now: dict) -> dict | None:
        if now.get("state") != "running":
            return None
        deaths = now.get("deaths", 0) + 1
        again = waiting and deaths < simulation.DEATHS
        why = "the process that ran it stopped"
        return {"deaths": deaths, "died": why, "group": None,
                **({"state": "queued"} if again else {"state": "failed", "error": why})}
    return _change(entry["id"], how)


def checks() -> list[dict]:
    """Every check, the newest first, without its files."""
    out = []
    if folder().is_dir():
        for d in sorted(folder().iterdir(), reverse=True):
            if d.is_dir() and d.name.isdigit():
                with contextlib.suppress(LookupError):
                    entry = _alive(_read(d.name))
                    out.append({**entry, "archived": (d / MANIFEST).exists(), "heading": title_of(entry)})
    return out


def check(check_id: str) -> dict:
    entry = _alive(_read(check_id))
    return {**entry, "archived": manifest_path(check_id).exists(), "heading": title_of(entry)}


def running() -> dict | None:
    return next((c for c in checks() if c["state"] == "running"), None)


def requeue(check_id: str) -> dict:
    """A running check a pause stops: queued again, from its first configuration without a verdict."""
    return _update(check_id, state="queued", group=None, current=None)


def _kill(entry: dict) -> None:
    if shutil.which("docker"):  # by its fixed name: also a container started after the entry was read
        subprocess.run(["docker", "rm", "-f", container_name(entry["id"])], capture_output=True, timeout=60)
    simulation.kill_group(entry.get("group"), entry.get("group_born"))


def kill_running(entry: dict) -> None:
    """Ends the worker of a check and its TLC: the worker first, so it records no verdict for the configuration it ran."""
    if simulation.same_process(entry.get("pid"), entry.get("born")):
        with contextlib.suppress(OSError):
            os.kill(entry["pid"], signal.SIGTERM)
    _kill(entry)


def stop(check_id: str) -> dict:
    """Stops a check, running or queued: it leaves the queue, the verdicts it has stay."""
    entry = check(check_id)
    if entry["state"] not in ("running", "queued"):
        raise ValueError(f"Model check {check_id} does not run.")
    with _exclusive():
        write_atomic(queue_file(), json.dumps([n for n in queued() if n != queue_name(check_id)]))
    entry = _update(check_id, state="stopped", finished=datetime.now(UTC).isoformat(timespec="seconds"), current=None, group=None)
    kill_running(entry)
    return {"check": check_id, "state": "stopped"}


def resume(check_id: str, hours: float = 0) -> dict:
    """Queues a stopped or failed check again: it goes on with the configurations without a verdict.
    With hours, those that ran out of time run again with that many hours each."""
    entry = check(check_id)
    if entry["state"] in ("running", "queued"):
        raise ValueError(f"Model check {check_id} runs or waits already.")
    if manifest_path(check_id).exists():
        raise ValueError(f"Model check {check_id} is archived. Unarchive it first, or run it again as a new check.")
    if hours and not 0 < hours <= MAX_HOURS:
        raise ValueError(f"Hours per configuration are more than 0 and at most {MAX_HOURS:g}.")
    again = [c for c, r in entry.get("results", {}).items() if hours and r.get("verdict") == "time"]
    results = {c: r for c, r in entry.get("results", {}).items() if c not in again}
    if len(results) == len(entry["configs"]):
        raise ValueError(f"Every configuration of model check {check_id} has a verdict. Give more hours to run those out of time again.")
    more = {**(entry.get("more_hours") or {}), **dict.fromkeys(again, hours)}  # the others keep the hours the check got
    with _exclusive():
        entry = _update(check_id, state="queued", error=None, deaths=0, results=results, more_hours=more, finished=None)
        write_atomic(queue_file(), json.dumps([n for n in queued() if n != queue_name(check_id)] + [queue_name(check_id)]))
    return {"check": check_id, "state": "queued", "left": len(entry["configs"]) - len(results)}


def rerun(check_id: str, hours: float = 0, by: str | None = None) -> str:
    """A new check of the files a check got, all its configurations from the start, the expected violations read anew.
    The check itself stays as it is."""
    entry = check(check_id)
    got = {name: file_text(check_id, name) for name in files(check_id)}
    return start(got, entry["spec"], [c for c in entry["configs"] if c in got], hours or entry["hours"], by=by,
                 source=entry.get("source"))


def delete(check_id: str) -> dict:
    """Deletes a check that ended, with its files and TLC's output."""
    entry = check(check_id)
    if entry["state"] in ("running", "queued"):
        raise ValueError(f"Model check {check_id} runs or waits. Stop it first.")
    if manifest_path(check_id).exists():
        raise ValueError(f"Model check {check_id} is archived. Unarchive it first.")
    shutil.rmtree(_dir(check_id))
    worker_log(check_id).unlink(missing_ok=True)
    return {"check": check_id, "deleted": True}


# Archived, as results are, see archive.py: the check with its files and TLC's output, without TLC's states.

MANIFEST, ZENODO = "manifest.json", "zenodo.json"


def manifest_path(check_id: str) -> Path:
    return _dir(check_id) / MANIFEST


def zenodo_path(check_id: str) -> Path:
    return _dir(check_id) / ZENODO


def exists(check_id: str) -> bool:
    return _dir(check_id).exists()


def archived_files(check_id: str) -> dict[str, Path]:
    d = _dir(check_id)
    return {str(p.relative_to(d)): p for p in sorted(d.rglob("*"))
            if p.is_file() and p.name not in (MANIFEST, ZENODO) and p.relative_to(d).parts[0] != "meta"}


def archive_summary(check_id: str) -> dict:
    """What a manifest tells of a check: what it checked and how the configurations ended. ValueError unless it is done."""
    entry = check(check_id)
    if entry["state"] != "done":
        raise ValueError(f"Model check {check_id} is {entry['state']}: only a check that is done is archived.")
    return {**{k: entry.get(k) for k in ("started", "finished", "spec", "hours", "fingerprint", "workers", "heap_mb")},
            "configs": len(entry["configs"]), "tlc": TLC_VERSION, "ended": summary(entry)}


def archive_title(check_id: str) -> tuple[str, str, list[str]]:
    s = archive_summary(check_id)
    ended = ", ".join(f"{n} {k}" for k, n in s["ended"].items() if n)
    return (f"OBGP model check {check_id}", f"TLC {s['tlc']} on {s['spec']}.tla, {s['configs']} configurations: {ended}.",
            ["BGP", "OBGP", "TLA+", "model checking"])


def place_archived(check_id: str, folder_in: Path) -> None:
    """A check fetched from Zenodo, put where the lab keeps checks."""
    folder().mkdir(parents=True, exist_ok=True)
    shutil.copytree(folder_in, _dir(check_id))


def files(check_id: str) -> list[str]:
    """The names of the files a check got."""
    spec = _dir(check_id) / "spec"
    return sorted(str(p.relative_to(spec)) for p in spec.rglob("*") if p.is_file() and NAME.match(str(p.relative_to(spec))))


def file_text(check_id: str, name: str) -> str:
    """One file a check got, as it got it."""
    if name not in files(check_id):
        raise LookupError(f"Model check {check_id} has no file {name}.")
    return (_dir(check_id) / "spec" / name).read_text()


def log(check_id: str, cfg: str = "", lines: int = 80) -> str:
    """The end of TLC's output for one configuration, without one the end of the worker's log."""
    entry = check(check_id)
    if cfg and cfg not in entry["configs"]:
        raise LookupError(f"Model check {check_id} has no configuration {cfg}.")
    path = out_path(check_id, cfg) if cfg else worker_log(check_id)
    if not path.exists():
        return ""
    return "\n".join(path.read_text(errors="replace").splitlines()[-max(1, min(lines, 2000)):])


# Running TLC

def parse(text: str, timed_out: bool = False) -> dict:
    """The verdict of TLC's output: ok when it searched every state without a
    violation, failed with the first error, time when it ran out of time, with
    the states it found and the depth of the search."""
    states = [int(s.replace(",", "")) for s in re.findall(r"([\d,]+) distinct states found", text)]
    depth = re.search(r"depth of the complete state graph search is (\d+)", text)
    out = {"states": states[-1] if states else None, "depth": int(depth[1]) if depth else None}
    error = re.search(r"^(Error: .*(?:is violated|violated).*|Temporal properties were violated.*|Error: .*)$", text, re.M)
    if "Model checking completed. No error has been found." in text and not error:
        return {**out, "verdict": "ok"}
    if timed_out:
        return {**out, "verdict": "time"}
    if error or "Parse Error" in text or "Semantic errors" in text:
        return {**out, "verdict": "failed", "error": (error[0] if error else "the specification does not parse")[:300]}
    return {**out, "verdict": "failed", "error": "TLC ended without a verdict"}


def jar() -> Path:
    """TLC, fetched once into the lab's cache and checked by its digest."""
    path = Path.home() / "obgp-lab" / "cache" / "tla" / f"tla2tools-{TLC_VERSION}.jar"
    if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == TLC_SHA256:
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(TLC_URL, timeout=300) as r:  # noqa: S310  a fixed https address
        data = r.read()
    if hashlib.sha256(data).hexdigest() != TLC_SHA256:
        raise RuntimeError("TLC did not match its digest")
    part = path.with_suffix(".part")
    part.write_bytes(data)
    part.replace(path)
    return path


def _image() -> None:
    """Tags the Java image under the lab's own name, pulled if missing, recorded for uninstall."""
    def present(image: str) -> bool:
        return subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=120).returncode == 0

    if present(LAB_JAVA_IMAGE):
        return
    pulled = not present(JAVA_IMAGE)
    if pulled:
        subprocess.run(["docker", "pull", "-q", JAVA_IMAGE], check=True, capture_output=True, timeout=1800)
    subprocess.run(["docker", "tag", JAVA_IMAGE, LAB_JAVA_IMAGE], check=True, capture_output=True, timeout=120)
    from .uninstall import record
    record(Path.home() / "obgp-lab", f"docker-image {LAB_JAVA_IMAGE}")
    if pulled:
        subprocess.run(["docker", "image", "rm", JAVA_IMAGE], capture_output=True, timeout=120)


def resources() -> tuple[int, int]:
    """TLC's workers, as a search of the simulator gets them, and its heap: a quarter
    of the memory the lab may use, at most HEAP_MAX_MB, at least 2 GiB."""
    from . import cluster, simulate

    workers = simulate.search_workers() or max(1, (os.cpu_count() or 2) - 2)
    try:
        heap = cluster.free()[1] // 4
    except Exception:  # noqa: BLE001
        heap = 4096
    return workers, max(2048, min(HEAP_MAX_MB, heap))


SPEC = re.compile(r"^\\\*\s*spec:\s*([A-Za-z0-9_][A-Za-z0-9_-]{0,63})\s*$", re.M)  # \* spec: BGPMC checks that module
SPEC_NAME = re.compile(r"^-+\s*MODULE\s+([A-Za-z0-9_]+)", re.M)


def module_of(entry: dict, cfg: str) -> str:
    """The module TLC checks with a configuration: its line \\* spec:, else the check's."""
    try:
        m = SPEC.search((_dir(entry["id"]) / "spec" / cfg).read_text())
    except OSError:
        m = None
    return m[1] if m else entry["spec"]


def command(check_id: str, cfg: str, spec: str, workers: int, heap_mb: int) -> tuple[list[str], str | None]:
    """TLC on one configuration: in the Java image, on the CPUs the lab may use, where
    Docker is there, else with the host's java. The container's name, if any."""
    d = _dir(check_id)
    shutil.rmtree(d / "meta", ignore_errors=True)  # what an interrupted run left
    docker = bool(shutil.which("docker"))
    tlc = ["nice", "-n", "19", "java", f"-Xmx{heap_mb}m", "-XX:+UseParallelGC", "-cp", "/tla/tla2tools.jar" if docker else str(jar()),
           "tlc2.TLC", "-config", cfg, "-workers", str(workers), "-lncheck", "final", "-deadlock",  # deadlock is not checked
           "-metadir", "/meta" if docker else str(d / "meta"), spec]
    if not docker:
        return tlc, None
    from .simulate import _lab_cpus

    _image()
    name = container_name(check_id)
    (d / "meta").mkdir()  # TLC's states on the lab's disk, not in the container's layer, removed after each configuration
    return (["docker", "run", "--rm", "--name", name, "--label", "obgp-lab", *_lab_cpus(workers), "--memory", f"{heap_mb + 2048}m",
             "--network", "none", "--pids-limit", "8192",
             "-v", f"{d / 'spec'}:/spec", "-v", f"{d / 'meta'}:/meta", "-v", f"{jar()}:/tla/tla2tools.jar:ro", "-w", "/spec", "-u", f"{os.getuid()}:{os.getgid()}",
             "-e", "HOME=/tmp", "-e", f"{host.MARK}=1", LAB_JAVA_IMAGE, *tlc], name)  # marked: the host load counts TLC as the lab's


def hours_of(entry: dict, cfg: str) -> float:
    """The hours one configuration may run: those a resume gave it, else those of the check."""
    return (entry.get("more_hours") or {}).get(cfg) or entry["hours"]


class Interrupted(Exception):
    """The check was stopped or paused before TLC began."""


def _run_one(entry: dict, cfg: str, workers: int, heap_mb: int) -> dict:
    out = out_path(entry["id"], cfg)
    out.parent.mkdir(parents=True, exist_ok=True)
    args, container = command(entry["id"], cfg, module_of(entry, cfg), workers, heap_mb)
    if check(entry["id"])["state"] != "running":
        raise Interrupted
    began, hours = time.monotonic(), hours_of(entry, cfg)
    with open(out, "w") as f:
        proc = subprocess.Popen(args, cwd=_dir(entry["id"]) / "spec", stdout=f, stderr=subprocess.STDOUT, start_new_session=True,
                                env={**os.environ, host.MARK: "1"})
        _update(entry["id"], current=cfg, current_began=time.time(), group=proc.pid, group_born=host.process_start(proc.pid), container=container)
        timed_out = False
        try:
            proc.wait(timeout=hours * 3600)
        except subprocess.TimeoutExpired:
            timed_out = True
            if container:
                subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=60)
            with contextlib.suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
    shutil.rmtree(_dir(entry["id"]) / "meta", ignore_errors=True)
    verdict = parse(out.read_text(errors="replace"), timed_out)
    if verdict.get("error") == "TLC ended without a verdict" and proc.returncode:  # Docker, memory or a signal: no verdict
        why = {125: "Docker could not start TLC", 137: f"TLC was killed, perhaps out of memory at {heap_mb + 2048} MiB"}.get(proc.returncode, "")
        raise RuntimeError(f"{cfg}: TLC ended with code {proc.returncode} without a verdict{', ' + why if why else ''}")
    return {**verdict, "seconds": round(time.monotonic() - began, 1)}


def execute(check_id: str) -> dict:
    """Runs a queued check in this process, the worker the queue starts: every
    configuration without a verdict yet, one after another."""
    with _exclusive():
        entry = check(check_id)
        if entry["state"] not in ("queued", "running"):
            raise ValueError(f"Model check {check_id} is {entry['state']}.")
        entry = _update(check_id, state="running", pid=os.getpid(), born=host.process_start(os.getpid()),
                        began=datetime.now(UTC).isoformat(timespec="seconds"))
    try:
        workers, heap = resources()
        _update(check_id, workers=workers, heap_mb=heap)
        for cfg in entry["configs"]:
            now = check(check_id)
            if now["state"] != "running":
                return now
            if cfg in now.get("results", {}):
                continue
            try:
                verdict = _run_one(entry, cfg, workers, heap)
            except Interrupted:
                return check(check_id)
            if check(check_id)["state"] != "running":  # stopped or paused meanwhile: this one has no verdict
                return check(check_id)
            _change(check_id, lambda now, cfg=cfg, verdict=verdict: {"results": {**now.get("results", {}), cfg: verdict}})
        changes = {"state": "done"}
    except Exception as e:  # noqa: BLE001  TLC or Docker failed: the check tells why, resume runs the configuration again
        changes = {"state": "failed", "error": str(e)[-300:]}
    changes |= {"finished": datetime.now(UTC).isoformat(timespec="seconds"), "group": None, "current": None, "container": None}
    entry = _change(check_id, lambda now: changes if now.get("state") == "running" else None)
    with _exclusive():
        write_atomic(queue_file(), json.dumps([n for n in queued() if n != queue_name(check_id)]))
    return entry


def trace(text: str) -> list[dict]:
    """TLC's counterexample, state by state: its title (number and action) and each variable with its value."""
    return _after_states(_states(text))


def _states(text: str) -> list[dict]:
    """TLC's counterexample as it printed it: per state its title and every variable as text, a loop back as back."""
    states, current, var = [], None, None
    for line in text.splitlines():
        if m := re.match(r"^(\d+): Back to state (\d+)", line):  # the behavior loops: a lasso
            states.append({"title": f"{m[1]}: back to state {m[2]}", "vars": [], "back": True})
            current, var = None, None
        elif m := re.match(r"^(\d+): (.*)$", line) or re.match(r"^State (\d+): (.*)$", line):
            action = re.sub(r" line \d+, col \d+ to line \d+, col \d+ of module \w+", "", m[2].strip("<>"))
            current, var = {"title": f"{m[1]}: {action}", "vars": []}, None
            states.append(current)
        elif current is not None and (m := re.match(r"^(?:/\\ )?(\w+) = (.*)$", line)):  # a single variable has no conjunction
            var = [m[1], m[2]]
            current["vars"].append(var)
        elif current is not None and var is not None and line.startswith(" "):
            var[1] += "\n" + line.strip()
        elif current is not None and not line.strip():
            var = None
        elif current is not None and line and not line.startswith(("/\\", " ")):
            current, var = None, None
    return states


def _after_states(states: list[dict]) -> list[dict]:
    out, before = [], {}
    for s in states:  # after the first state only what changed, as a reader follows a behavior
        if s.get("back"):
            out.append({"title": s["title"], "vars": [], "same": 0})
            continue
        now = dict(s["vars"])
        changed = [(k, v) for k, v in now.items() if before.get(k) != v]
        out.append({"title": s["title"], "vars": changed if before else list(now.items()), "same": len(now) - len(changed) if before else 0})
        before = now
    return out


# A counterexample played in the simulator, with GoBGP's decision code. A configuration says which mode of the lab it
# is with \* mode: obgp-rp-pn and which variable holds the messages with \* deliveries: inbox, a function from receiver
# to sender to the sequence of messages, each a record with t ("ann", "wd" or "rr") and p, the path.
MODE = re.compile(r"^\\\*\s*mode:\s*([a-z0-9-]+)\s*$", re.M)
DELIVERIES = re.compile(r"^\\\*\s*deliveries:\s*(\w+)\s*$", re.M)
KINDS = {"ann": "update", "wd": "withdraw", "rr": "refresh"}


def value(text: str):
    """A value as TLC prints it: numbers, strings, booleans, <<sequences>> as lists, {sets} as lists, [records] and
    (k :> v @@ ...) functions as dicts."""
    tokens = re.findall(r'"(?:[^"\\]|\\.)*"|<<|>>|\|->|:>|@@|-?\d+|TRUE|FALSE|[A-Za-z_]\w*|[\[\](){},]', text)
    pos = 0

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def items(end):
        out = []
        while tokens[pos] != end:
            out.append(one())
            if tokens[pos] == ",":
                take()
        take()
        return out

    def one():
        t = take()
        if t == "<<":
            return items(">>")
        if t == "{":
            return items("}")
        if t == "[":
            rec = {}
            while tokens[pos] != "]":
                k = take()
                take()  # |->
                rec[k] = one()
                if tokens[pos] == ",":
                    take()
            take()
            return rec
        if t == "(":
            fn = {}
            while tokens[pos] != ")":
                k = one()
                take()  # :>
                fn[k if not isinstance(k, list) else tuple(k)] = one()
                if tokens[pos] == "@@":
                    take()
            take()
            return fn
        if t.startswith('"'):
            return t[1:-1]
        if t in ("TRUE", "FALSE"):
            return t == "TRUE"
        if re.fullmatch(r"-?\d+", t):
            return int(t)
        return t

    return one()


def _at(f, k):
    """f[k] of a TLA+ function, printed as a sequence where its domain is 1..n."""
    return f[k - 1] if isinstance(f, list) else f[k]


def _queues(inbox) -> dict[tuple[int, int], list]:
    keys = range(1, len(inbox) + 1) if isinstance(inbox, list) else inbox.keys()
    return {(u, x): _at(_at(inbox, u), x) for u in keys for x in (range(1, len(_at(inbox, u)) + 1) if isinstance(_at(inbox, u), list) else _at(inbox, u).keys())}


def order(text: str, var: str, numbers: list[int]) -> tuple[list[dict], list[dict]]:
    """The order of a counterexample for the simulator, routers by their index in the network, numbers the
    specification's number of each, and per step what the model did: kind (deliver, event or refresh), from, to and
    the message as the simulator records one."""
    at = {str(n): i for i, n in enumerate(numbers)}
    steps, model, before = [], [], None
    for st in _states(text):
        if st.get("back"):
            model.append({"kind": "back", "title": st["title"]})
            break
        got = dict(st["vars"])
        if var not in got:
            raise ValueError(f"The counterexample has no variable {var}.")
        now = _queues(value(got[var]))
        action = st["title"].split(": ", 1)[1].split("(")[0].strip() if ": " in st["title"] else ""
        if before is not None:
            taken = [(u, x) for (u, x), q in before.items() if q and now.get((u, x)) == q[1:]]
            if taken:
                u, x = taken[0]
                m = before[(u, x)][0]
                path = [at[str(r)] for r in m.get("p", [])]
                steps.append({"kind": "deliver", "from": at[str(x)], "to": at[str(u)]})
                model.append({"kind": "deliver", "from": at[str(x)], "to": at[str(u)], "message": KINDS.get(m.get("t"), m.get("t")), "path": path})
            elif any(len(now[k]) > len(before[k]) and now[k][-1].get("t") == "rr" for k in now if k in before):
                model.append({"kind": "refresh", "action": action})  # the simulator asks at once: no step of its own
            else:
                steps.append({"kind": "event"})
                model.append({"kind": "event", "action": action})
        before = now
    return steps, model


def compare(model: list[dict], played: dict, asns: list[int] | None = None) -> dict:
    """Where code and model part: the first step whose message differs, or where the simulator had nothing."""
    asn = lambda i: (asns[i] if asns and i < len(asns) else 65001 + i)
    code = [st for st in played.get("steps") or []]
    k, agree = 0, 0
    for i, m in enumerate(model):
        if m["kind"] in ("refresh", "back"):
            continue
        if k >= len(code):
            diverged = (played.get("result") or {}).get("diverged") or {}
            return {"agree": agree, "step": i, "model": m, "code": None, "reason": diverged.get("reason", "the simulator ended")}
        c = code[k]
        k += 1
        if m["kind"] == "event":
            agree += 1
            continue
        want = [asn(r) for r in m["path"]]
        if c.get("kind") != m["message"] or (m["message"] == "update" and (c.get("path") or []) != want):
            return {"agree": agree, "step": i, "model": m, "code": {"kind": c.get("kind"), "path": c.get("path") or []}}
        agree += 1
    return {"agree": agree, "step": None, "steps": sum(m["kind"] in ("deliver", "event") for m in model)}


def _deliveries(text: str, trace_text: str) -> str | None:
    """The variable of messages: the one the configuration names with \\* deliveries:, else the first in the
    counterexample that holds per router and neighbor a queue of records with a field t."""
    if m := DELIVERIES.search(text):
        return m[1]
    for state in _states(trace_text):  # in the first state that has a message
        for name, shown in state["vars"]:
            try:
                queues = _queues(value(shown))
            except (ValueError, KeyError, IndexError, TypeError, AttributeError):
                continue
            records = [r for q in queues.values() if isinstance(q, list) for r in q]
            if records and all(isinstance(q, list) for q in queues.values()) and all(isinstance(r, dict) and "t" in r for r in records):
                return name
    return None


def sequence(check_id: str, cfg: str) -> dict | None:
    """A counterexample as a sequence diagram draws it: routers by the network's names, each delivery with its path,
    each event as the network names it, and how it ends. None where the configuration names no network or no
    variable of messages, or has no counterexample."""
    text = file_text(check_id, cfg)
    net_name = NETWORK.search(text)
    result = (check(check_id).get("results") or {}).get(cfg) or {}
    if not net_name or result.get("verdict") != "failed":
        return None
    inst = json.loads(file_text(check_id, f"networks/{net_name[1]}.json"))
    names = inst.get("names") or [str(i) for i in range(inst["routers"])]
    trace_text = log(check_id, cfg, lines=100000)
    if not (var := _deliveries(text, trace_text)):
        return None
    try:
        _, model = order(trace_text, var, numbers(inst))
    except (ValueError, KeyError, IndexError):
        return None
    events = [e for e in inst.get("events") or [] if e.get("after", 0) >= 0 and e.get("kind") != "expect"]
    said = {"withdraw": "the origin withdraws", "announce": "the origin announces again"}
    steps, end, k = [], None, 0
    for m in model:
        if m["kind"] == "deliver":
            label = "→".join(names[r] for r in m["path"]) if m["message"] == "update" else m["message"]
            steps.append({"kind": "deliver", "from": m["from"], "to": m["to"], "label": label})
        elif m["kind"] == "event":
            e = events[k] if k < len(events) else {}
            k += 1
            label = said.get(e.get("kind")) or (f"link {names[e['from']]} to {names[e['to']]} comes up" if e.get("kind") == "up" else "an event")
            steps.append({"kind": "event", "label": label})
        elif m["kind"] == "back":
            end = f"From here it repeats from {m['title'].split('back to ')[-1]}, without end"
    error = result.get("error") or ""
    if end is None:
        inv = re.search(r"Invariant (\w+) is violated", error)
        end = f"{inv[1]} is false here" if inv else "The property is violated here"
    return {"names": names, "steps": steps, "end": end}


def playable(check_id: str, cfg: str) -> str | None:
    """Why a configuration's counterexample cannot be played in the simulator, None if it can."""
    text = file_text(check_id, cfg)
    if not (MODE.search(text) and DELIVERIES.search(text)):
        return "Its configuration names no mode (\\* mode:) or no variable of messages (\\* deliveries:)."
    if network(check_id, cfg) is None:
        return "Its configuration names no network (\\* network:)."
    if (check(check_id).get("results") or {}).get(cfg, {}).get("verdict") != "failed":
        return "It has no counterexample."
    return None


def play(check_id: str, cfg: str) -> dict:
    """A configuration's counterexample played in the simulator in its order, compared step by step."""
    if why := playable(check_id, cfg):
        raise ValueError(why)
    text = file_text(check_id, cfg)
    mode, var = MODE.search(text)[1], DELIVERIES.search(text)[1]
    inst = json.loads(file_text(check_id, f"networks/{NETWORK.search(text)[1]}.json"))
    steps, model = order(log(check_id, cfg, lines=100000), var, numbers(inst))
    run = {k: v for k, v in inst.items() if k not in ("names", "numbers")}
    with simulation._REPLAY:
        played = simulate.trace({**run, "seed": 1, "order": steps}, mode)
    played["compare"] = compare(model, played, inst.get("asns"))
    played["model"], played["names"] = model, inst.get("names")
    played["verdict"] = verdict(played["compare"], inst.get("asns"), inst.get("names"))
    if played["verdict"]["agree"]:
        best = (played.get("result") or {}).get("best") or []
        without = [shown(inst.get("names"), i) for i, b in enumerate(best) if b is None and i != inst.get("origin", 0)]
        if without:
            names = without[0] if len(without) == 1 else ", ".join(without[:-1]) + " and " + without[-1]
            played["verdict"]["why"] += f" At its end {names} {'has' if len(without) == 1 else 'have'} no route."
    return played


def numbers(inst: dict) -> list[int]:
    """The specification's number of each router of a network: numbers where the lab wrote them beside its own
    names, else the names themselves, as gen.sh writes them."""
    return inst.get("numbers") or [int(x) for x in inst.get("names") or range(1, inst["routers"] + 1)]


def shown(names: list[str] | None, i: int) -> str:
    """A router as the map names it: the network's name, router and a number for a bare number, else r and its index."""
    if not names or i >= len(names):
        return f"r{i}"
    return f"router {names[i]}" if names[i].isdigit() else names[i]


def verdict(c: dict, asns: list[int] | None = None, names: list[str] | None = None) -> dict:
    """What the page says of a comparison, routers as the simulator's map names them."""
    hop = lambda a: shown(names, asns.index(a) if asns and a in asns else a - 65001)
    def said(kind, path):
        if kind == "update":
            return f"an update via {'→'.join(hop(a) for a in path)}" if path else "an update"
        return {"withdraw": "a withdrawal", "refresh": "a route refresh request"}.get(kind, kind)
    n = c["agree"]
    if c["step"] is None:
        return {"agree": True, "label": "Model and code agree", "steps": f"{c['steps']} steps of the counterexample",
                "why": f"GoBGP's decision code takes every one of the {c['steps']} steps of the counterexample as the model does."}
    m, code = c["model"], c["code"]
    want = said(m["message"], [65001 + r if not asns else asns[r] for r in m["path"]]) if m["kind"] == "deliver" else "an event"
    where = f"from {shown(names, m['from'])} to {shown(names, m['to'])}" if m["kind"] == "deliver" else ""
    got = said(code["kind"], code["path"]) if code else (c.get("reason") or "nothing").replace("nothing to deliver", "has nothing to deliver")
    got = got if code is None else f"delivers {got}"
    got = re.sub(r"from (\d+) to (\d+)", lambda x: f"from {shown(names, int(x[1]))} to {shown(names, int(x[2]))}", got)
    return {"agree": False, "label": "Model and code differ", "steps": f"{n} of the counterexample's steps alike",
            "why": f"After {n} alike, the model delivers {want} {where}, while the code {got}.".replace("  ", " ")}


def readable(cfg: str) -> str:
    """A configuration as a person reads it: each constant, invariant and property on a line of its own."""
    out = []
    for line in cfg.splitlines():
        head, _, rest = line.partition(" ")
        items = rest.split()
        if head in ("CONSTANTS", "CONSTANT", "INVARIANTS", "INVARIANT", "PROPERTIES", "PROPERTY") and len(items) > 1 \
                and (not head.startswith("CONSTANT") or all(re.fullmatch(r"\w+(=|<-)\S+", i) for i in items)):
            out += [head, *(f"  {i}" for i in items)]
        else:
            out.append(line)
    return "\n".join(out)


PROGRESS = re.compile(r"([\d,]+) distinct states found.*?([\d,]+) states left on queue")


def lab_name(check_id: str, net: str) -> str:
    """The name a network of a check gets in the lab, from the whole check id, short enough for a name."""
    n, digits = int(check_id), ""
    while n:
        n, d = divmod(n, 36)
        digits = "0123456789abcdefghijklmnopqrstuvwxyz"[d] + digits
    return f"tla-{digits}-{net}"[:63]


def from_lab(name: str) -> tuple[str, str] | None:
    """The check and network an experiment of the lab was made from, by the name lab_name gave it, else None."""
    if not (m := re.fullmatch(r"tla-([0-9a-z]+)-.+", name or "")):
        return None
    check_id = str(int(m[1], 36))
    try:
        entry = check(check_id)
    except LookupError:
        return None
    nets = {v["name"] for v in networks(check_id, entry["configs"]).values()}
    return next(((check_id, n) for n in sorted(nets) if lab_name(check_id, n) == name), None)


def configs_of(check_id: str, net: str) -> dict[str, str]:
    """The configurations of a check that name a network, by the mode each checks."""
    entry = check(check_id)
    return {mode_of(check_id, c): c for c, v in networks(check_id, entry["configs"]).items() if v["name"] == net and mode_of(check_id, c)}


def to_lab(check_id: str, cfg: str) -> str:
    """Makes the network a configuration names an experiment of the lab: the network a topology, its events a
    scenario, every mode of the lab a variant, so that real routers run what the model checked. The lab checks every
    run for its properties, the model's invariants it does not know. Returns the experiment's name, the same for the
    same network. An experiment made before stays as it is, with any change made to it since."""
    text = file_text(check_id, cfg)
    if not (m := NETWORK.search(text)):
        raise ValueError("Its configuration names no network (\\* network:).")
    inst = {k: v for k, v in json.loads(file_text(check_id, f"networks/{m[1]}.json")).items() if k not in ("names", "numbers")}
    name = lab_name(check_id, m[1])
    if config.path(name).exists():
        return name
    example = {"instance": {"family": "model", **inst}, "finding": {"mode": mode_of(check_id, cfg) or "obgp-rp", "kind": "model"}}
    written, skipped = simulate.export([example], name=name, overwrite=True,
                                       description=f"The network {m[1]} of model check {check_id}, as TLC checked it")
    if not written:
        raise ValueError("; ".join(r for reasons in skipped.values() for r in reasons) or "The lab cannot play this network.")
    config.save(config.Experiment.model_validate({
        "name": name, "runs": 6, "topologies": [name], "scenarios": [name],
        "description": f"The network {m[1]} of model check {check_id}, played on real routers: /model-checks/{check_id}/config?name={cfg}",
        "variants": [{"name": v, "mode": v.removesuffix("-pn"), **({"per_neighbor": True} if v.endswith("-pn") else {})} for v in simulation.MODES]}))
    return name


def mode_of(check_id: str, cfg: str) -> str:
    """The mode a configuration checks: its line \\* mode:, else from a name as gen.sh gives it,
    topology-pruning-tables, where pruning is none, soft, hard or refresh and tables one or pn. Empty if neither."""
    try:
        if m := MODE.search((_dir(check_id) / "spec" / cfg).read_text()):
            return m[1]
    except OSError:
        pass
    return _named_mode(cfg)


def _named_mode(cfg: str) -> str:
    """The mode a name as gen.sh gives it says, topology-pruning-tables[-rest], else empty."""
    parts = cfg.removeprefix("cfg/").removesuffix(".cfg").split("-")
    by = {v: k for k, v in MODEL_PRUNING.items()}
    if len(parts) >= 3 and parts[1] in by and parts[2] in ("one", "pn"):
        return by[parts[1]] + ("-pn" if parts[2] == "pn" else "")
    return ""


def topology_of(cfg: str) -> str:
    """The topology of a configuration named as gen.sh names them, topology-pruning-tables[-suffix]."""
    return cfg.removeprefix("cfg/").removesuffix(".cfg").split("-")[0]


def estimate(entry: dict) -> dict:
    """How far a check is: seconds since it began, TLC's states and open queue in the configuration it checks,
    and the seconds left, estimated from configurations that ended on the same topology, the median of
    their times. left_s counts only the configurations it can estimate, unknown tells how many it cannot.
    at_most_s is the bound the hours per configuration set."""
    import statistics

    done = entry.get("results") or {}
    left = [c for c in entry["configs"] if c not in done]
    by_topology: dict[str, list[float]] = {}
    for c, r in done.items():
        if r.get("verdict") == "ok" and r.get("seconds") is not None:
            by_topology.setdefault(topology_of(c), []).append(r["seconds"])
    now, current = time.time(), entry.get("current") if entry.get("state") == "running" else None
    out = {"elapsed_s": None, "states": None, "queue": None, "left_s": 0.0, "unknown": 0,
           "at_most_s": sum(hours_of(entry, c) for c in left) * 3600}
    if entry.get("began"):
        end = datetime.fromisoformat(entry["finished"]).timestamp() if entry.get("finished") and entry.get("state") != "running" else now
        out["elapsed_s"] = round(end - datetime.fromisoformat(entry["began"]).timestamp())
    for c in left:
        typical = by_topology.get(topology_of(c))
        if not typical:
            out["unknown"] += 1
            continue
        median = statistics.median(typical)
        if c == current and entry.get("current_began"):  # what it took so far counts: never less than that left
            median = max(0.0, median - (now - entry["current_began"]))
        out["left_s"] += median
    if current and entry.get("current_began"):
        out["at_most_s"] -= min(hours_of(entry, current) * 3600, now - entry["current_began"])
        path = out_path(entry["id"], current)
        with contextlib.suppress(OSError):
            if found := PROGRESS.findall(path.read_text(errors="replace")[-4000:]):
                out["states"], out["queue"] = (int(x.replace(",", "")) for x in found[-1])
    out["left_s"] = round(out["left_s"])
    out["at_most_s"] = round(max(0, out["at_most_s"]))
    return out


def summary(entry: dict) -> dict:
    """How many configurations ended how: holds, expected, unexpected, time, and how many are left."""
    expect, results = entry.get("expect") or {}, entry.get("results") or {}
    seen = [outcome(results.get(c), expect.get(c)) for c in entry["configs"]]
    return {k: seen.count(k) for k in ("holds", "expected", "unexpected", "time")} | {"left": seen.count(None)}
