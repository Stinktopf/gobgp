"""Results: the list, each result with its tabs, and comparisons."""

import csv
import io
import json
import logging
import os
import re
import threading
from collections import defaultdict
from pathlib import Path
from statistics import median
from urllib.parse import urlencode

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from ... import (
    analysis,
    archive,
    config,
    marks,
    simulate,
    simulation,
    tla,
)
from ... import problems as problems_module
from ...problems import PROPERTIES, allowed_predicted, fails, twins_of, verdict
from ...problems import grouped as problem_groups
from ...problems import look as problems_look
from ...problems import of as problems_of
from ...problems import predictable as problems_predictable
from ...results import Dataset, RunKey, folder_size, storage
from ..common import (
    METRICS,
    back,
    download,
    find,
    gone,
    jobs,
    metrics_of,
    problems,
    still,
    with_error,
)
from ..context import allowed_failures, render
from ..jobs import AGAIN
from .experiments import start, wake

router = APIRouter()


# From what ran to the numbers, over time, a single run, and how it was set up.
TABS = {"runs": "Runs", "table": "Table", "charts": "Charts", "replay": "Replay", "quality": "Quality", "details": "Details"}
HOTSPOTS = 15  # functions the Benchmark area lists of a variant


SERIES_CACHE: dict = {}  # (result, topology, scenario, done runs) -> series of every variant


def short_function(name: str) -> str:
    """A Go function without the module path of gobgpd, which every one of its own shares."""
    return name.removeprefix("github.com/osrg/gobgp/v4/")


def performance(dataset: Dataset, topology: str, scenario: str, variant: str, against: str = "") -> dict:
    """What the Benchmark area shows of a topology and scenario: the speed
    rule's verdicts, the parts per variant, and the hotspots of one variant
    against a reference, by default the baseline commit of its mode, if it has one."""
    e = dataset.experiment
    names = [v.name for v in e.variants if not v.records]  # a benchmark's recordings are its input, not measured
    twins = twins_of(e)
    refs = {v.name: v.ref for v in e.variants}
    candidates = [v for v in names if v in twins and refs[v] != refs[twins[v][0]]]
    # Whether a variant has profiles, from its runs, without reading them: only the pair shown is read.
    profiled = [v for v in names if any(analysis.profiled_fully(dataset.run(k)) for k in dataset.keys()
                                        if (k.topology, k.scenario, k.variant) == (topology, scenario, v) and dataset.is_done(k))]
    variant = variant if variant in names else next(iter(candidates), None) or next(iter(profiled), names[0])
    if against not in names or against == variant:
        against = twins[variant][0] if variant in twins else None  # the A/A twin too: against it, its changes are timing
    mine = analysis.profile_cell(dataset, topology, scenario, variant)
    base = analysis.profile_cell(dataset, topology, scenario, against) if against else None
    cells = {v: c for v, c in ((variant, mine), (against, base)) if c is not None}
    hotspots = []
    if mine["runs"]:
        # The long runners: the most time in a function itself, as pprof's top, what it calls besides as cum.
        for fn, flat in sorted(mine["flat"].items(), key=lambda x: (-x[1], x[0]))[:HOTSPOTS]:
            cum = mine["cum"].get(fn, flat)
            row = {"name": fn, "short": short_function(fn), "flat": flat, "cum": cum}
            if base and base["runs"]:
                row["change"] = cum - base["cum"].get(fn, 0.0)
            hotspots.append(row)
    changes = []
    if mine["runs"] and base and base["runs"]:
        delta = {fn: mine["cum"].get(fn, 0.0) - base["cum"].get(fn, 0.0) for fn in mine["cum"].keys() | base["cum"].keys()}
        changes = [{"name": fn, "short": short_function(fn), "change": d, "before": base["cum"].get(fn, 0.0)}
                   for fn, d in sorted(delta.items(), key=lambda x: (-abs(x[1]), x[0]))[:10] if abs(d) >= 0.005]
    allocated = [{"name": fn, "short": short_function(fn), "mb": mb}
                 for fn, mb in sorted((mine.get("allocated") or {}).items(), key=lambda x: (-x[1], x[0]))[:10]]
    speed = analysis.speed(dataset) if e.speed else None
    return {"variant": variant, "against": against, "cells": cells, "mine": mine, "base": base, "hotspots": hotspots,
            "changes": changes, "allocated": allocated,
            "verdicts": [c for c in (speed or {}).get("cells", []) if (c["topology"], c["scenario"]) == (topology, scenario)],
            "speed": speed}


def result_context(dataset: Dataset, tab: str, topology: str = "", scenario: str = "", variant: str = "") -> dict:
    experiment = dataset.experiment
    status = dataset.status
    topologies = experiment.topologies
    topology = topology if topology in topologies else topologies[0]
    scenarios = experiment.cases_of(topology)  # those that run on it
    context = {
        "result": dataset,
        "experiment": experiment,
        "status": status,
        "queued": dataset.name in jobs.queue(),
        "again_state": simulate.again(dataset),
        "archiving": archive.ARCHIVING.get(dataset.name),
        # The experiment file it was made from, if it is still there.
        "source": experiment.name if config.path_ok(experiment.name) and config.path(experiment.name).exists() else None,
        "topology": topology,
        "scenario": scenario if scenario in scenarios else "",
        "integrity": analysis.integrity(dataset),
        "problems": (found := problems_of(dataset)),
        "verdict": verdict(dataset, found),
        "starred": dataset.name in marks.starred("result"),
        # Runs, not problems: a run that broke two properties is one run. Only what fails a run: the runner marks
        # every failed check, the simulator may have predicted it.
        "failed_runs": len(runs_of(found, lambda p: p["kind"] == "check" and fails(p))),
        "broke_runs": len(runs_of(found, lambda p: p["kind"] == "property" and fails(p))),
        # Failed or broken only as the simulator predicted: told apart, it does not fail the result.
        "predicted_runs": len(runs_of(found, lambda p: p["kind"] in ("check", "property") and p.get("predicted") is True)
                              - runs_of(found, lambda p: p["kind"] in ("check", "property") and p.get("predicted") is not True)),
        # Failed or broken where the simulator cannot play the mode or scenario: told, not judged.
        "unjudged_runs": len({(p["topology"], p["variant"], p["scenario"], p["run"]) for p in found
                              if p["kind"] in ("check", "property") and p.get("predicted", False) is None and not p.get("unanswered", False)}),
        "unjudged_causes": unjudged(found),
    }
    if tab == "table":
        context["running"] = status.get("current") if status.get("state") == "running" else None
        groups = {(g["scenario"], g["variant"]): g for g in analysis.summary(dataset) if g["topology"] == topology}
        context["table"] = [
            {"scenario": s, "cells": [groups.get((s, v.name)) for v in experiment.variants]}
            for s in scenarios
        ]
        context["paired"] = lambda s, variant, metric, baseline: analysis.paired(dataset, topology, s, metric, variant, baseline)
        context["failed_checks"] = lambda: analysis.failed_checks(dataset, topology)  # read only for the checks
        context["primary"] = analysis.primary(dataset) if experiment.primary else None
    # Profiles or a speed rule: the result links to the Benchmark area.
    context["performance_on"] = experiment.sampling.profile_s > 0 or experiment.speed is not None
    if context["performance_on"]:
        from .performance import kind_of  # it imports this module

        context["performance_ready"] = kind_of(dataset) is not None
    if dataset.state == "archived":
        from ... import zenodo

        context["zenodo_tokens"] = zenodo.state()
        context["index_entry"] = archive.entry(dataset)
    if tab in ("charts", "quality"):
        # The chosen scenario, by default the first that has runs.
        done = {k.scenario for k in dataset.keys() if k.topology == topology and dataset.is_done(k)}
        context["scenario"] = scenario if scenario in scenarios else next((s for s in scenarios if s in done), scenarios[0])
    if tab == "quality":
        # Simulator and lab side by side for the chosen topology and scenario, in the order of the variants.
        order = [v.name for v in experiment.variants]
        try:
            cells = simulate.agreement(dataset)["cells"]
        except Exception:  # e.g. a result whose files are gone: the tab shows the rest
            cells = []
        context["agree"] = sorted((c for c in cells if c["topology"] == topology and c["scenario"] == context["scenario"]),
                                  key=lambda c: order.index(c["variant"]) if c["variant"] in order else len(order))
    if tab == "runs":
        context["problem_groups"] = problem_groups(context["problems"])
        log = dataset.path / "lab.log"
        lines = log.read_text().splitlines()[-300:] if log.exists() else []
        # "2026-09-30 11:04:08,590 INFO message" as (time, level, message)
        # A run as "topology/variant/scenario#run", with only the parts that tell runs of this result apart.
        many_topologies = len(experiment.topologies) > 1
        many_scenarios = any(len(experiment.cases_of(t)) > 1 for t in experiment.topologies)
        def short(message: str) -> str:
            if not (k := re.match(r"([^/\s]+)/([^/\s]+)/([^#\s]+)#(\d+):", message)):
                return message
            parts = [k[1]] * many_topologies + [k[2]] + [k[3]] * many_scenarios
            return "/".join(parts) + f" #{k[4]}:" + message[k.end():]
        context["log"] = [(m[2], m[3], short(m[4])) if (m := re.match(r"(\S+) (\S+?)(?:,\d+)? (\w+) (.*)", line)) else ("", "", line)
                          for line in lines]
        # topology -> variant -> scenario -> the state of every run
        metrics = analysis.run_summary(dataset) if any(dataset.is_done(k) for k in dataset.keys()) else {}

        # A run that failed a check or broke a property is failed alike, one whose every failure was foretold allowed.
        broke = defaultdict(list)
        for p in context["problems"]:
            if p["kind"] in ("check", "property", "unmeasured"):
                broke[RunKey(p["topology"], p["variant"], p["scenario"], p["run"])].append(p)

        def cell(key: RunKey) -> dict:
            if dataset.is_done(key):
                run = dataset.run(key)
                facts = run_facts(dataset, key, run, metrics.get(str(key), {}))
                found = broke.get(key, [])
                facts["facts"] = [f"{PROPERTIES[p['cause']]}: {p.get('brief', p['message'])}" for p in found if p["kind"] in ("property", "unmeasured")] + facts["facts"]
                return {"state": problems_look(run, found, facts["allowed"], problems_predictable(dataset, key)), **facts}
            running = str(key) == status.get("current") and status.get("state") == "running"
            return {"state": "running" if running else "pending"}
        context["grid"] = {t: {v.name: {s: [cell(RunKey(t, v.name, s, i)) for i in range(1, experiment.runs + 1)]
                                        for s in experiment.cases_of(t)} for v in experiment.variants} for t in experiment.topologies}
    if tab == "quality":  # the chosen topology and scenario, as the charts above the table
        context["sampling_rows"] = [r for r in sampling_table(dataset) if (r["topology"], r["scenario"]) == (topology, context["scenario"])]
    if tab == "replay":
        context["scenario"] = scenario if scenario in scenarios else scenarios[0]
        context["runs"] = list(range(1, experiment.runs + 1))
    return context


# Settings of an experiment as people read them.
SETTING_NAMES = {"hold_time": "hold time, s", "keepalive": "keepalive, s", "connect_retry": "connect retry, s", "mrai": "MRAI, s",
                 "graceful_restart": "graceful restart", "interval": "interval, s", "stable_s": "stable after, s",
                 "cpus": "CPUs", "memory_mb": "memory, MiB", "router_limit_mb": "memory per router, MiB"}


def comparison(first: Dataset, second: Dataset, topology: str, metric: str) -> dict:
    """What two results share, how their setup differs, and one metric of both."""
    ea, eb = first.experiment, second.experiment
    topologies = [t for t in ea.topologies if t in eb.topologies]
    scenarios = [s for s in ea.cases() if s in eb.cases()]  # with the values of their sweeps
    shared = [v.name for v in ea.variants if v.name in {w.name for w in eb.variants}]
    topology = topology if topology in topologies else (topologies or [""])[0]
    differences = []

    def differ(label: str, x, y) -> None:
        if isinstance(x, dict) and isinstance(y, dict):  # setting by setting
            for k in dict.fromkeys([*x, *y]):
                differ(f"{label} {SETTING_NAMES.get(k, k.replace('_', ' '))}", x.get(k, "–"), y.get(k, "–"))
        elif x != y:
            differences.append((label, str(x), str(y)))

    va, vb = {v.name: v for v in ea.variants}, {v.name: v for v in eb.variants}
    for v in shared:
        differ(f"{v}: code", first.commits.get(v, "")[:8], second.commits.get(v, "")[:8])
        differ(f"{v}: mode", va[v].summary(), vb[v].summary())
    only = lambda xs, ys: ", ".join(x for x in xs if x not in ys) or "–"
    differ("Variants only in one", only(va, vb), only(vb, va))
    differ("Topologies only in one", only(ea.topologies, eb.topologies), only(eb.topologies, ea.topologies))
    differ("Scenarios only in one", only(ea.cases(), eb.cases()), only(eb.cases(), ea.cases()))
    differ("BGP", ea.bgp.model_dump(), eb.bgp.model_dump())
    differ("Sampling", ea.sampling.model_dump(), eb.sampling.model_dump())
    differ("Runs per combination", ea.runs, eb.runs)
    differ("Seed", ea.seed, eb.seed)
    # The cluster as set, overlaid with what a result recorded of it: older ones record nothing, newer ones CPUs and memory.
    differ("Cluster", {**ea.cluster.model_dump(), **(first.meta.get("cluster") or {})}, {**eb.cluster.model_dump(), **(second.meta.get("cluster") or {})})
    changed = [t for t in topologies if first.topology(t) != second.topology(t)]
    changed += [s for s in scenarios if first.scenario(s) != second.scenario(s)]
    differ("Changed since", "–", ", ".join(changed) or "–")
    groups = [{(g["scenario"], g["variant"]): g for g in analysis.summary(d) if g["topology"] == topology} for d in (first, second)]
    rows = [{"scenario": s, "cells": [[(groups[i].get((s, v)) or {}).get("metrics", {}).get(metric) for i in (0, 1)] for v in shared]}
            for s in scenarios]
    return {"first": first, "second": second, "topologies": topologies, "topology": topology, "variants": shared,
            "rows": rows, "differences": differences, "metric": metric, "digits": ea.digits()}


def run_facts(dataset: Dataset, key: RunKey, run: dict, m: dict) -> dict:
    """Whether a run's routes came to rest, and how exactly it was measured:
    the rate the routers sampled at against the rate set, and how busy the
    host was. None where the run does not tell, e.g. one that ended in an error."""
    if run.get("status") == "error":
        return {"settled": None, "allowed": False, "facts": [run["message"]] if run.get("message") else []}
    if not m:
        return {"settled": None, "allowed": False, "facts": []}
    settled = analysis.rested(run, m) is True
    set_hz = 1 / dataset.experiment.sampling_of(key.variant).interval
    # Short lines of label and value, the title already names the state.
    # A settle time below the resolution, two intervals of the slowest router, says only that much.
    resolution = 2 / m["sample_hz_min"] if m.get("sample_hz_min") else None
    facts = [(f"Rest: within {resolution:.2g} s" if resolution and m["settle_s"] < resolution else f"Rest: after {m['settle_s']:g} s")] if settled else []
    if m.get("sample_hz") is not None:
        slowest = (m.get("sample_slowest") or [[None]])[0][0]
        facts.append(f"Sampling: {m['sample_hz']:g} of {set_hz:g} Hz, slowest {m['sample_hz_min']:g}"
                     + (f" ({slowest})" if slowest else "") + f", exact to {2 / m['sample_hz_min']:.2g} s")
    if host := run.get("host"):
        facts.append(f"Host CPU: {100 * host['cpu_mean']:.0f} % mean, {100 * host['cpu_max']:.0f} % peak"
                     + (f", others {100 * host['others_mean']:.0f} %" if "others_mean" in host else ""))
    # Checks the scenario allows this mode to fail, with what went wrong. Predicted only where the simulator failed them too.
    allowed = allowed_failures(run)
    for e in allowed:
        found = problems(e.get("problems", []))
        facts.append(f"Allowed by the scenario at step {e.get('step')}: " + (found[0] if found else "a check")
                     + (f" and {len(found) - 1} more" if len(found) > 1 else ""))
    return {"settled": settled, "allowed": bool(allowed) and allowed_predicted(dataset, key, run) is True, "facts": facts}


def sampling_table(dataset: Dataset) -> list[dict]:
    """Per topology, scenario and variant, and in it per run: the rate set,
    the rate the median router and the slowest router sampled at, the
    longest gap between two samples of a router, the resolution (two
    intervals of the slowest router), and the load of the host, on average,
    at its peak, how long at its limit, and by others. A group at the limit
    comes first."""
    metrics = analysis.run_summary(dataset)
    done = dataset.statuses()  # one look into the folder, not one per run
    groups = defaultdict(list)
    for k in dataset.keys():
        if k in done and str(k) in metrics:
            groups[k.topology, k.scenario, k.variant].append(k)
    rows = []
    for t, sc in dataset.experiment.combinations():
        for v in dataset.experiment.variants:
            keys = sorted(groups[t, sc, v.name], key=lambda k: k.index)
            if not keys:
                continue
            set_hz = 1 / dataset.experiment.sampling_of(v.name).interval
            runs = []
            for k in keys:
                run = dataset.run(k)
                m, h, rest = metrics[str(k)], run.get("host") or {}, analysis.rested(run, metrics[str(k)])
                slowest = (m.get("sample_slowest") or [[None, m.get("sample_hz_min")]])[0]
                runs.append({"index": k.index, "hz": m.get("sample_hz"), "slowest": slowest[1], "slowest_router": slowest[0],
                             "gap": m.get("sample_gap_s"), "cpu_mean": h.get("cpu_mean"), "cpu_max": h.get("cpu_max"),
                             "saturated": h.get("saturated_s"), "others": h.get("others_mean"), "others_cores": h.get("others_cores_mean"),
                             "no_rest": rest is False, "settle": m.get("settle_s") if rest else None})
            pick = lambda f, field, runs=runs: (f(vs) if (vs := [r[field] for r in runs if r[field] is not None]) else None)
            row = {"topology": t, "scenario": sc, "variant": v.name, "set_hz": set_hz, "runs": runs,
                   "hz": pick(median, "hz"), "slowest": pick(min, "slowest"), "gap": pick(max, "gap"),
                   "cpu_mean": pick(median, "cpu_mean"), "cpu_max": pick(max, "cpu_max"), "saturated": pick(max, "saturated"),
                   "others": pick(median, "others"), "others_cores": pick(max, "others_cores"), "no_rest": any(r["no_rest"] for r in runs),
                   "rested": sum(r["settle"] is not None for r in runs)}
            for r in [row, *runs]:
                r["resolution"] = 2 / r["slowest"] if r["slowest"] else None
                # What is at the limit, each on its own: sampling or the host.
                r["slow"] = r["slowest"] is not None and r["slowest"] < analysis.SLOW_SAMPLING * set_hz
                r["busy"] = r["cpu_max"] is not None and r["cpu_max"] > analysis.BUSY_HOST
                r["limit"] = r["slow"] or r["busy"]
                r["below"] = r["hz"] is not None and r["hz"] < 0.95 * set_hz  # worth naming the rate set
            rows.append(row)
    return sorted(rows, key=lambda r: not r["limit"])


def runs_of(found: list[dict], which) -> set:
    """The runs with a problem of which."""
    return {(p["topology"], p["variant"], p["scenario"], p["run"]) for p in found if which(p)}




# The list of results keeps per result its bytes and its verdict on disk, so that a restart does not count them anew.
# They are kept as long as the files at the top of the result, the metrics and the code that judges stay the same:
# a run that ends changes status.json, its analysis analysis.json, a new answer of the simulator its own file.
_listed: dict[str, dict] | None = None
_listed_at: Path | None = None
_listed_lock = threading.Lock()
_CODE = tuple(int(Path(m.__file__).stat().st_mtime) for m in (analysis, problems_module))


def _listed_path() -> Path:
    return config.SETTINGS / "cache" / "results-list.json"


def _made_of(dataset: Dataset) -> list:
    try:
        top = sorted((e.name, e.stat().st_mtime_ns) for e in os.scandir(dataset.path) if e.is_file())
    except OSError:
        top = []
    return [analysis.VERSION, list(_CODE), [list(t) for t in top]]


def _listing(dataset: Dataset) -> dict:
    """What the list keeps of a result, the entry made anew once what it was made of changed."""
    global _listed, _listed_at
    with _listed_lock:
        if _listed is None or _listed_at != _listed_path():
            _listed_at = _listed_path()
            try:
                _listed = json.loads(_listed_at.read_text())
            except (OSError, ValueError):
                _listed = {}
        made_of, key = _made_of(dataset), str(dataset.path)
        entry = _listed.get(key)
        if not entry or entry.get("made_of") != made_of:
            entry = _listed[key] = {"made_of": made_of}
        return entry


def _keep_listed() -> None:
    with _listed_lock:
        if _listed is not None and _listed_at is not None:
            _listed_at.parent.mkdir(parents=True, exist_ok=True)
            config.write_atomic(_listed_at, json.dumps(_listed))


def warm_list() -> None:
    """Counts and judges every result the list shows, at the start of the server, so that no visitor waits for it."""
    for d in Dataset.all() + Dataset.older():
        try:
            size_of(d)
            known_verdict(d)
        except Exception as e:  # noqa: BLE001  one damaged result must not stop the others
            logging.getLogger("uvicorn.error").warning("warming up %s: %s", d.name, e)


def size_of(dataset: Dataset) -> int:
    """The bytes of a result, counted again once it changed."""
    entry = _listing(dataset)
    if "size" not in entry:
        entry["size"] = folder_size(dataset.path)
        _keep_listed()
    return entry["size"]


def known_verdict(dataset: Dataset) -> dict | None:
    """The verdict of a finished result once its summary is made: the list never waits for an analysis, it shows the
    verdict once one is made, and keeps it until the result changed, e.g. after predict_again."""
    if dataset.status.get("state") != "finished":
        return None
    entry = _listing(dataset)
    if "verdict" not in entry:
        if analysis.summary_if_known(dataset) is None:
            return None
        try:
            entry["verdict"] = verdict(dataset)
        except (OSError, ValueError, KeyError):
            return None
        _keep_listed()
    return entry["verdict"]


def series_of(dataset: Dataset, topology: str, scenario: str) -> dict:
    """The time series of every variant of a scenario. Reading every sample
    takes seconds for large results, so they are kept until another run of
    the scenario is done."""
    done = tuple(sorted((str(k), (dataset.path / k.path / "run.json").stat().st_mtime)
                        for k in dataset.keys() if k.topology == topology and k.scenario == scenario and dataset.is_done(k)))
    key = (str(dataset.path), topology, scenario, done)
    if (series := SERIES_CACHE.get(key)) is None:
        series = {v.name: analysis.series(dataset, topology, v.name, scenario) for v in dataset.experiment.variants}
        SERIES_CACHE[key] = series
        while len(SERIES_CACHE) > 32:
            SERIES_CACHE.pop(next(iter(SERIES_CACHE)))
    return series



def unjudged(found: list[dict]) -> list[dict]:
    """What the simulator cannot play, by cause: its title, the runs and the variants, the most runs first."""
    by: dict[str, dict] = {}
    for p in found:
        if p["kind"] in ("check", "property") and p.get("predicted", False) is None and not p.get("unanswered", False):
            what = "Failed a check" if p["kind"] == "check" else PROPERTIES[p["cause"]]
            g = by.setdefault(what, {"what": what, "runs": set(), "variants": set()})
            g["runs"].add((p["topology"], p["variant"], p["scenario"], p["run"]))
            g["variants"].add(p["variant"])
    return sorted(({"what": g["what"], "runs": len(g["runs"]), "variants": sorted(g["variants"])} for g in by.values()),
                  key=lambda g: -g["runs"])

@router.get("/results", response_class=HTMLResponse)
def results(request: Request, show: str = "all", error: str = ""):
    every, older = Dataset.all(), Dataset.older()
    sizes = {d.name: size_of(d) for d in every + older}
    used = {state: sum(sizes[d.name] for d in every + older if d.state == state) for state in ("private", "archived", "legacy")}
    pick = lambda datasets: [d for d in datasets if show in ("all", d.state)]
    names = {d.name for d in every + older}
    remote = [line for line in archive.items_index("result") if line["name"] not in names] if show in ("all", "archived") else []
    verdicts = {d.name: known_verdict(d) for d in every}
    starred = marks.starred("result")
    every = sorted(every, key=lambda d: d.name not in starred)  # starred first, each part in its order
    return render(request, "results.html", nav="results", results=pick(every), older=pick(older), remote=remote, show=show, verdicts=verdicts,
                  sizes=sizes, storage=storage(used), error=error, starred=starred, notes=marks.counts("result"),
                  analysing={d.name for d in every if str(d.path) in analysis.PROGRESS},
                  answering={d.name: a["state"] for d in every if (a := waiting_again(d))})





@router.get("/results/compare", response_class=HTMLResponse)
def results_compare(request: Request, a: str, b: str, topology: str = "", metric: str = ""):
    """Two results side by side: what differs in their setup, and every
    metric of the scenarios and variants they share, the first one at first."""
    first, second = find(a), find(b)
    metrics = {k: m for k, m in METRICS.items() if k != "checks"}
    return render(request, "compare.html", nav="results", metrics=metrics,
                  **comparison(first, second, topology, metric if metric in metrics else next(iter(metrics))))


@router.get("/results/{name}", response_class=HTMLResponse)
def result(request: Request, name: str, tab: str = "runs", metric: str = "",
           topology: str = "", scenario: str = "", error: str = "", variant: str = ""):
    tab = tab if tab in TABS else "runs"
    dataset = find(name)
    # The simulator answers again: judged anew once it answered, the page waits for it as for the analysis.
    if (again := waiting_again(dataset)) is not None:
        return render(request, "result-analysing.html", nav="results", result=dataset, again=again)
    # Runs to measure, e.g. new ones or after a new version of the metrics: the page opens at once and shows how far it is.
    if measuring(dataset):
        return render(request, "result-analysing.html", nav="results", result=dataset, progress=analysis.PROGRESS.get(str(dataset.path)))
    metrics = metrics_of(dataset)
    metric = metric if metric in metrics else next(iter(metrics))
    from .simulation import network_tools, tools  # a result made from a case or a model check shows it in every tool
    name, case_tools = dataset.experiment.name, None
    if tab == "runs" and (case := simulation.from_lab(name)):
        case_tools = tools(*case)
    elif tab == "runs" and (net := tla.from_lab(name)):
        case_tools = network_tools(*net)
    return render(request, "result.html", nav="results", tab=tab, metric=metric, tabs=TABS, metrics=metrics, case_tools=case_tools,
                  error=error, marks_on={"kind": "result", "name": dataset.name}, **result_context(dataset, tab, topology, scenario, variant))


def waiting_again(dataset: Dataset) -> dict | None:
    """The simulator's new answer for a result while it waits in the queue or plays, None otherwise."""
    again = simulate.again(dataset)
    return again if again and again.get("state") in ("queued", "running") else None


def measuring(dataset: Dataset) -> bool:
    """Whether runs of a result wait for their metrics. They are then measured
    in the background: a page never measures, so that no request waits for
    another's analysis, which takes seconds for a run that oscillates."""
    if str(dataset.path) in analysis.PROGRESS or analysis.to_measure(dataset) > 0:
        return analysis.analyse_in_background(dataset)
    return False


@router.get("/results/{name}/analysing", response_class=HTMLResponse)
def result_analysing(request: Request, name: str):
    """How far the analysis of a result is, or the simulator's new answer, polled by its waiting page, which
    reloads once it is done."""
    dataset = find(name)
    if (again := waiting_again(dataset)) is not None:
        return render(request, "partials/analysing.html", result=dataset, again=again)
    if (progress := analysis.PROGRESS.get(str(dataset.path))) is None:
        return HTMLResponse("", headers={"HX-Refresh": "true"})
    return render(request, "partials/analysing.html", result=dataset, progress=progress)


@router.get("/results/{name}/partials/header", response_class=HTMLResponse)
def result_header(request: Request, name: str):
    if not (dataset := Dataset.find(name)):
        return gone()
    if measuring(dataset):
        return Response(status_code=204)  # htmx keeps what it shows until the new runs are measured
    return still(dataset, render(request, "partials/result-header.html", **result_context(dataset, "")))


@router.get("/results/{name}/partials/{tab}", response_class=HTMLResponse)
def result_partial(request: Request, name: str, tab: str, metric: str = "",
                   topology: str = "", scenario: str = "", variant: str = ""):
    if tab not in TABS:
        raise HTTPException(404)
    if not (dataset := Dataset.find(name)):
        return gone()
    if measuring(dataset):
        return Response(status_code=204)
    metrics = metrics_of(dataset)
    metric = metric if metric in metrics else next(iter(metrics))
    return still(dataset, render(request, f"partials/tab-{tab}.html", tab=tab, metric=metric, metrics=metrics,
                                 **result_context(dataset, tab, topology, scenario, variant)))


@router.get("/results/{name}/replay")
def result_replay(name: str, topology: str, scenario: str, variant: str, run: int = 1):
    dataset = find(name)
    key = RunKey(topology, variant, scenario, run)
    e = dataset.experiment
    if (topology, scenario) not in e.combinations() or variant not in [v.name for v in e.variants]:
        raise HTTPException(404)
    if not dataset.is_done(key) or dataset.run(key)["status"] == "error":
        return JSONResponse({"missing": True})
    t = dataset.topology(topology)
    # The modes of a mixed run mark its OBGP routers; other runs mark none.
    topology = {"routers": t["routers"], "roles": t["roles"], "modes": dataset.run(key).get("modes")}
    return JSONResponse({**analysis.replay(dataset, key), "topology": topology})


@router.get("/results/{name}/summary.csv")
def result_summary_csv(name: str):
    """Every metric of every topology, scenario and variant: median, range and runs."""
    dataset = find(name)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["topology", "scenario", "variant", "runs", "checks_passed", "checks_runs",
                     *[f"{m}_{k}" for m in analysis.METRICS for k in ("median", "min", "max", "n", "ci_low", "ci_high", "ci_level", "router_min", "router_max")]])
    for g in analysis.summary(dataset):
        checks = g.get("checks") or {}
        row = [g["topology"], g["scenario"], g["variant"], g["runs"], checks.get("passed", ""), checks.get("runs", "")]
        for m in analysis.METRICS:
            v = g["metrics"].get(m) or {}
            row += [v.get(k, "") for k in ("median", "min", "max", "n", "ci_low", "ci_high", "ci_level", "router_min", "router_max")]
        writer.writerow(row)
    return download(out.getvalue(), f"{name}-summary.csv", "text/csv")


@router.get("/results/{name}/series.csv")
def result_series_csv(name: str, topology: str, scenario: str):
    """The time series of one scenario, one row per second, variant and metric."""
    dataset = find(name)
    e = dataset.experiment
    if (topology, scenario) not in e.combinations():
        raise HTTPException(404)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["t_s", "variant", "metric", "median", "ci_low", "ci_high", "ci_level", "router_min", "router_max"])
    for v, s in series_of(dataset, topology, scenario).items():
        for m in analysis.SERIES:
            for i, t in enumerate(s["t"]):
                values = [s["metrics"][m][k][i] for k in ("median", "ci_low", "ci_high", "ci_level", "min", "max")]
                if values[0] is not None:
                    writer.writerow([t, v, m, *values])
    return download(out.getvalue(), f"{name}-{topology}-{scenario}-series.csv", "text/csv")


@router.get("/results/{name}/curve")
def result_curve(name: str, topology: str, scenario: str, metric: str):
    dataset = find(name)
    e = dataset.experiment
    if (topology, scenario) not in e.combinations() or metric not in METRICS or metric == "checks" \
            or not (e.sweep_of(scenario) or analysis.size_series(e.topologies)):
        raise HTTPException(404)
    return JSONResponse(analysis.curve(dataset, topology, scenario, metric))


@router.get("/results/{name}/progress")
def result_progress(name: str):
    """How many runs are done, for pages that tell when new ones are."""
    s = find(name).status
    return JSONResponse({"done": s.get("done", 0), "state": s.get("state")})


@router.get("/results/{name}/series")
def result_series(name: str, topology: str, scenario: str):
    """Time series of every variant for the charts, on a common time axis."""
    dataset = find(name)
    experiment = dataset.experiment
    if (topology, scenario) not in experiment.combinations():
        raise HTTPException(404)
    variants = [v.name for v in experiment.variants]
    per_variant = series_of(dataset, topology, scenario)
    t = sorted({x for s in per_variant.values() for x in s["t"]})
    metrics = {m: {} for m in analysis.SERIES}
    for v, s in per_variant.items():
        index = {x: i for i, x in enumerate(s["t"])}
        for m in analysis.SERIES:
            metrics[m][v] = {k: [s["metrics"][m][k][index[x]] if x in index else None for x in t] for k in ("median", "ci_low", "ci_high", "ci_level", "min", "max")}
    # Events per variant: until_stable lets the variants take different times.
    events = {v: s["events"] for v, s in per_variant.items()}
    return JSONResponse({"t": t, "variants": variants, "metrics": metrics, "events": events})


@router.post("/results/{name}/stop")
def stop(request: Request, name: str):
    jobs.stop(find(name).name)
    return RedirectResponse(back(request, f"/results/{name}"), 303)


@router.post("/results/{name}/resume")
def resume(name: str, start_cluster: bool = Form(False)):
    jobs.enqueue(find(name).name)
    problem = wake(start_cluster)
    return RedirectResponse(f"/results/{name}" + (f"?{urlencode({'error': problem})}" if problem else ""), 303)


@router.post("/results/{name}/predict-again")
def result_predict_again(name: str):
    """Queues the simulator's new answer for a result that does not run, first: its page waits for it, then judges anew."""
    find(name)
    try:
        jobs.enqueue_again(name)
    except ValueError as e:
        return RedirectResponse(f"/results/{name}?{urlencode({'error': str(e)})}", 303)
    return RedirectResponse(f"/results/{name}", 303)


@router.post("/results/{name}/predict-again/stop")
def result_predict_again_stop(name: str):
    """Stops the simulator's new answer for a result: the result keeps the predictions it had."""
    find(name)
    jobs.stop(AGAIN + name)
    return RedirectResponse(f"/results/{name}", 303)


@router.post("/results/{name}/archive")
def result_archive(name: str):
    """Starts archiving a finished private result in the background, see lab/archive.py."""
    try:
        archive.start(find(name))
    except ValueError as e:
        return RedirectResponse(f"/results/{name}?{urlencode({'error': str(e)})}", 303)
    return RedirectResponse(f"/results/{name}", 303)


@router.post("/results/{name}/unarchive")
def result_unarchive(name: str):
    try:
        archive.unfreeze(find(name))
    except ValueError as e:
        return RedirectResponse(f"/results/{name}?{urlencode({'error': str(e)})}", 303)
    return RedirectResponse(f"/results/{name}", 303)


@router.post("/results/{name}/zenodo")
async def result_zenodo(name: str, use: str = Form(""), confirm: str = Form("")):
    """Uploads an archived result as a draft to the Zenodo it names, sandbox or real, confirmed by typing
    "upload to sandbox" or "upload to zenodo". After one, asks Zenodo whether it was published and keeps its DOI."""
    from ... import zenodo

    dataset = find(name)
    try:
        if dataset.state != "archived":
            raise ValueError(f"{name} is not archived")
        if (z := dataset.zenodo) and not z.get("doi"):
            found = await run_in_threadpool(zenodo.status, z["id"], z["use"])
            if not found["doi"] or not found["submitted"]:
                raise ValueError("Zenodo has not published it yet: complete and publish the draft there, then fetch the DOI.")
            dataset.set_zenodo({**z, **{k: found[k] for k in ("doi", "url") if found.get(k)}})
        elif not z:
            if confirm.strip().lower() != {"sandbox": "upload to sandbox", "real": "upload to zenodo"}.get(use):
                raise ValueError("Not uploaded: the confirmation did not match.")
            tar = await run_in_threadpool(archive.pack, dataset)
            e = dataset.experiment
            try:
                out = await run_in_threadpool(zenodo.draft, tar, f"OBGP lab result {dataset.name}", e.description or e.name,
                                              ["BGP", "OBGP", "route oscillation", "measurement"], use)
            finally:
                tar.unlink(missing_ok=True)  # Zenodo has it, or it is packed again
            dataset.set_zenodo(out)
    except ValueError as e:
        return RedirectResponse(f"/results/{name}?{urlencode({'error': str(e)})}", 303)
    return RedirectResponse(f"/results/{name}", 303)


@router.post("/results/fetch/{name}")
async def result_fetch(name: str):
    """Fetches an archived result of the index from Zenodo."""
    line = next((line for line in archive.items_index("result") if line["name"] == name), None)
    try:
        if not line:
            raise ValueError(f"{name} is not in the index of archived results")
        await run_in_threadpool(archive.fetch, line)
    except ValueError as e:
        return RedirectResponse(f"/results?{urlencode({'error': str(e)})}", 303)
    return RedirectResponse(f"/results/{name}", 303)


# Picked results: their names in the query, as the confirmation posts nothing else.
@router.post("/results/delete")
def results_delete(request: Request):
    problems = []
    for name in request.query_params.getlist("names"):
        try:
            find(name).delete()
        except (ValueError, OSError, HTTPException) as error:
            problems.append(f"{name}: {getattr(error, 'detail', error)}")
    return RedirectResponse("/results" + (f"?{urlencode({'error': 'Not deleted: ' + ' '.join(problems)})}" if problems else ""), 303)


@router.post("/results/run-again")
def results_run_again(request: Request):
    problems, started = [], set()
    for name in request.query_params.getlist("names"):
        dataset = Dataset.find(name)
        experiment = dataset.experiment.name if dataset else None
        if experiment in started:  # once for every experiment
            continue
        try:
            if not experiment or not config.path_ok(experiment) or not config.path(experiment).exists():
                raise ValueError("its experiment file is gone")
            start(experiment)
            started.add(experiment)
        except ValueError as error:
            problems.append(f"{name}: {error}")
    return RedirectResponse("/results" + (f"?{urlencode({'error': 'Not started: ' + ' '.join(problems)})}" if problems else ""), 303)


@router.post("/results/{name}/delete")
def result_delete(request: Request, name: str):
    dataset = find(name)
    try:
        dataset.delete()
    except (ValueError, OSError) as error:
        return RedirectResponse(with_error(back(request, f"/results/{name}"), str(error)), 303)
    return RedirectResponse("/results", 303)
