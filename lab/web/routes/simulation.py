"""Simulation: searches of the simulator, their findings, and each finding
replayed step by step, every mode at hand."""

import json
import re
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from ... import archive, marks, simulation, tla
from ... import topology as topology_names
from ..common import with_error
from ..context import render

router = APIRouter()


@router.get("/simulation", response_class=HTMLResponse)
def area(request: Request, search: str = "", error: str = "", tab: str = ""):
    """The searches of the simulator, newest first, starred above."""
    if tab == "checks":  # where the model checks were before they got a page of their own
        return RedirectResponse("/model-checks", status_code=301)
    if search:  # where a search was before it got a page of its own
        return RedirectResponse(f"/simulation/{search}", status_code=301)
    marked = marks.starred("search")
    every = sorted(({**s, "left_s": simulation.left_s(s), "starred": s["id"] in marked} for s in simulation.searches()),
                   key=lambda s: not s["starred"])  # starred first, each part newest first
    return render(request, "simulation.html", nav="simulation", searches=every, error=error, search_notes=marks.counts("search"),
                  remote=[line for line in archive.items_index("search") if line["name"] not in {s["id"] for s in every}])


def _search_title(entry: dict) -> str:
    """A search as its page and the way back to it name it."""
    return f"Up to {entry['routers']} routers" + (f", {entry['family']}" if entry.get("family") else "")


_PART = {"less-preferred": "other", "more-preferred": "other", "longer-paths": "other", "shorter-paths": "other", "repeat-update": "way"}


@router.get("/simulation/{search_id}", response_class=HTMLResponse)
def search_page(request: Request, search_id: str, error: str = ""):
    """One search: its problems by kind, how many cases each mode has, at rest and on the way to rest."""
    try:
        current = simulation.search(search_id)
    except LookupError:
        raise HTTPException(404, f"No search {search_id}.") from None
    current["left_s"] = simulation.left_s(current)
    current["starred"] = search_id in marks.starred("search")
    groups, starred = [], simulation.stars(search_id)
    found = [{**p, "label": simulation.modes_label(p["modes"]), "starred": p["id"] in starred} for p in simulation.problems(current)]
    if marked := [p for p in found if p["starred"]]:  # first, out of their own groups
        groups.append({"kind": "starred", "problems": marked})
    for p in found:
        if p["starred"]:
            continue
        if not groups or groups[-1]["kind"] != p["kind"]:
            groups.append({"kind": p["kind"], "problems": []})
        groups[-1]["problems"].append(p)
    per_mode = {}  # cases per mode: at rest, on the way to rest, or other routes than BGP's
    for p in found:
        part = "way" if p["kind"].startswith("transient-") else _PART.get(p["kind"], "rest")
        for m in p["modes"]:
            per_mode.setdefault(m, {"rest": 0, "way": 0, "other": 0})[part] += len(p["examples"])
    rank = {m: i for i, m in enumerate(simulation.MODES)}
    bars = [{"label": m, "total": sum(n.values()), "parts": [{"key": k, "n": n[k]} for k in ("rest", "way", "other")]}
            for m, n in sorted(per_mode.items(), key=lambda kv: (rank.get(kv[0], len(rank)), kv[0]))]
    return render(request, "simulation-search.html", nav="simulation", current=current, title=_search_title(current), groups=groups, error=error, bars=bars,
                  problems=len(found), cases=sum(len(p["examples"]) for p in found), case_notes=marks.counts("case"),
                  marks_on={"kind": "search", "name": search_id}, **_archive_context("search", search_id))


def _archive_context(kind: str, item_id: str) -> dict:
    """What a page needs to archive an item and bring it to Zenodo."""
    from ... import zenodo
    return {"zenodo": archive.item_zenodo(kind, item_id), "index_entry": archive.item_entry(kind, item_id), "zenodo_tokens": zenodo.state()}


@router.get("/simulation/{search_id}/state")
def state(request: Request, search_id: str):
    """Polled while a search waits or runs: how far it is, and a reload once it ended."""
    try:
        entry = simulation.search(search_id)
    except LookupError:
        entry = {"state": "gone"}
    if entry["state"] not in ("running", "queued"):
        return Response(headers={"HX-Refresh": "true"})
    return render(request, "partials/search-progress.html", s={**entry, "left_s": simulation.left_s(entry)})


@router.post("/simulation/searches")
def start():
    """A search that checks everything, queued beside the results: it runs when nothing runs before it."""
    try:
        search_id = simulation.start(by="web interface")
    except ValueError as e:
        return RedirectResponse(with_error("/simulation", str(e)), status_code=303)
    return RedirectResponse(f"/simulation/{search_id}", status_code=303)


@router.post("/simulation/{search_id}/stop")
def stop(search_id: str):
    try:
        simulation.stop(search_id)
    except (LookupError, ValueError) as e:
        return RedirectResponse(with_error(f"/simulation/{search_id}", str(e)), status_code=303)
    return RedirectResponse("/simulation", status_code=303)  # a stopped search is gone


@router.post("/simulation/delete")
def delete_picked(request: Request):
    """The searches picked in the list, as Results deletes them."""
    problems = []
    for search_id in request.query_params.getlist("ids"):
        try:
            simulation.delete(search_id)
        except (LookupError, ValueError) as e:
            problems.append(f"{search_id}: {e}")
    return RedirectResponse(with_error("/simulation", "Not deleted: " + " ".join(problems)) if problems else "/simulation", status_code=303)


def _archive_action(kind: str, item_id: str, action: str, use: str = "", confirm: str = "") -> None:
    """Archive, unarchive or the Zenodo step of a search or model check, see archive.py."""
    match action:
        case "archive":
            archive.freeze_item(kind, item_id)
        case "unarchive":
            archive.unfreeze_item(kind, item_id)
        case "zenodo":
            archive.zenodo_item(kind, item_id, use, confirm)


@router.post("/simulation/fetch")
async def search_fetch(name: str):
    """An archived search of the index, fetched from Zenodo."""
    line = next((line for line in archive.items_index("search") if line["name"] == name), None)
    try:
        if not line:
            raise ValueError(f"{name} is not in the index of archived searches")
        await run_in_threadpool(archive.fetch_item, line)
    except ValueError as e:
        return RedirectResponse(with_error("/simulation", str(e)), status_code=303)
    return RedirectResponse(f"/simulation/{name}", status_code=303)


@router.post("/simulation/{search_id}/archive")
@router.post("/simulation/{search_id}/unarchive")
@router.post("/simulation/{search_id}/zenodo")
async def search_archive(request: Request, search_id: str, use: str = Form(""), confirm: str = Form("")):
    action = request.url.path.rsplit("/", 1)[1]
    try:
        await run_in_threadpool(_archive_action, "search", search_id, action, use, confirm)
    except (LookupError, ValueError) as e:
        return RedirectResponse(with_error(f"/simulation/{search_id}", str(e)), status_code=303)
    return RedirectResponse(f"/simulation/{search_id}", status_code=303)


@router.post("/simulation/{search_id}/delete")
def delete(search_id: str):
    try:
        simulation.delete(search_id)
    except (LookupError, ValueError) as e:
        return RedirectResponse(with_error(f"/simulation/{search_id}", str(e)), status_code=303)
    return RedirectResponse("/simulation", status_code=303)


def _check(check_id: str) -> dict:
    try:
        entry = tla.check(check_id)
    except LookupError:
        raise HTTPException(404, f"No model check {check_id}.") from None
    return {**entry, "ended": tla.summary(entry), "estimate": tla.estimate(entry)}


@router.get("/model-checks", response_class=HTMLResponse)
def model_checks(request: Request, error: str = ""):
    """The model checks, newest first."""
    checks = [{**c, "ended": tla.summary(c), "estimate": tla.estimate(c)} for c in tla.checks()]
    return render(request, "model-checks.html", nav="model-checks", checks=checks, error=error,
                  remote=[line for line in archive.items_index("check") if line["name"] not in {c["id"] for c in checks}])


@router.get("/model-checks/{check_id}", response_class=HTMLResponse)
def model_check(request: Request, check_id: str, error: str = ""):
    """A model check: its configurations by topology, each with its verdict, and the files it got."""
    entry = _check(check_id)
    results, expect, groups = entry.get("results") or {}, entry.get("expect") or {}, {}
    for c in entry["configs"]:
        net, mode, rest = tla.config_parts(check_id, c)
        topology, result = net or tla.topology_of(c), results.get(c) or {}
        name = c.removeprefix("cfg/").removesuffix(".cfg")
        groups.setdefault(topology, []).append({
            "config": c, "label": name.removeprefix(topology + "-") or name, "mode": mode, "rest": rest, "expect": expect.get(c),
            "outcome": tla.outcome(result, expect.get(c)), "error": result.get("error"), "states": result.get("states"),
            "depth": result.get("depth"), "seconds": result.get("seconds"),
            "current": c == entry.get("current") and entry["state"] == "running",
            "href": f"/model-checks/{check_id}/config?name={c}"})
    rank = {m: i for i, m in enumerate(tla.MODEL_MODES)}
    for rows in groups.values():  # in the lab's order of modes, as the bars
        rows.sort(key=lambda r: (rank.get(r["mode"], len(rank)), r["rest"], r["label"]))
    by_mode = {}  # how often each mode holds and fails, over every topology
    for rows in groups.values():
        for r in rows:
            by_mode.setdefault(r["mode"] or "other", []).append(r)
    if list(by_mode) == ["other"]:  # a specification without modes: one bar for all
        by_mode = {"all": by_mode["other"]}
    order = ("unexpected", "expected", "time", "holds", None)
    bars = [{"label": k, "total": len(v), "parts": [{"key": o or "left", "n": sum(r["outcome"] == o for r in v)} for o in order]}
            for k, v in sorted(by_mode.items(), key=lambda kv: (rank.get(kv[0], len(rank)), kv[0]))]
    networks = {}  # per group the network its configurations name
    for n in tla.networks(check_id, entry["configs"]).values():
        networks.setdefault(n["name"], n)
    try:
        spec_from = tla.check(entry["source"]["spec"])["heading"] if (entry.get("source") or {}).get("spec") else None
    except LookupError:
        spec_from = None
    bars = bars if any(b["total"] > 1 for b in bars) else []  # one configuration per mode: the table says it
    tool_cols = False  # per mode what the simulator saw in its orders and the lab in its runs, beside TLC's verdict
    for topology, rows in groups.items():
        t = network_tools(check_id, networks[topology]["name"]) if topology in networks else None
        if not t:
            continue
        by = {r["mode"]: r for r in t["ladder"]}
        known = bool(t["case_href"] or t["sim_known"])
        for r in rows:
            got = by.get(r["mode"]) or {}
            r.update(sim=got.get("sim"), sim_known=known, lab=got.get("lab"), lab_name=t["lab"][0]["name"] if t["lab"] else None)
            tool_cols = tool_cols or bool(known or r["sim"] or r["lab"])
    return render(request, "model-check.html", nav="model-checks", check=entry, error=error, files=tla.files(check_id), spec_from=spec_from,
                  groups=[{"name": topology_names.display(k), "rows": v, "network": networks.get(k)} for k, v in groups.items()], bars=bars, tool_cols=tool_cols,
                  **_archive_context("check", check_id))


@router.get("/model-checks/{check_id}/state")
def model_check_state(request: Request, check_id: str):
    """Polled while a check waits or runs: how far it is, and a reload once it ended."""
    try:
        entry = _check(check_id)
    except HTTPException:
        entry = {"state": "gone"}
    if entry["state"] not in ("running", "queued"):
        return Response(headers={"HX-Refresh": "true"})
    return render(request, "partials/check-progress.html", c=entry)


@router.get("/model-checks/{check_id}/config", response_class=HTMLResponse)
def model_check_config(request: Request, check_id: str, name: str):
    """One configuration of a check: its verdict and TLC's output, a counterexample among it."""
    entry = _check(check_id)
    if name not in entry["configs"]:
        raise HTTPException(404, f"Model check {check_id} has no configuration {name}.")
    result, expect = (entry.get("results") or {}).get(name) or {}, (entry.get("expect") or {}).get(name)
    outcome = tla.outcome(result, expect)
    live = name == entry.get("current") and entry["state"] == "running"
    if request.headers.get("HX-Request") and not live:  # the polled page: TLC ended, the whole page with the verdict
        return Response(headers={"HX-Refresh": "true"})
    verdict = {"holds": "Holds", "expected": "Violated as expected", "unexpected": "Unexpected",
               "time": "Out of time", None: "Runs" if live else "No verdict yet"}[outcome]
    return render(request, "model-check-config.html", nav="model-checks", check=entry, config=name, expect=expect, outcome=outcome, live=live,
                  verdict=verdict, result={"states": None, "depth": None, "seconds": None, "error": None, **result},
                  label=tla.config_label(check_id, name) or name.removeprefix("cfg/").removesuffix(".cfg"), log=(log := tla.log(check_id, name, 4000)), trace=tla.trace(log),
                  cfg=tla.readable(tla.file_text(check_id, name)) if name in tla.files(check_id) else "", network=tla.network(check_id, name),
                  player=_player(check_id, name), sequence=tla.sequence(check_id, name) if outcome in ("expected", "unexpected") else None,
                  headline=_headline(outcome, result, live), why=_why(outcome, result, expect, len(tla.trace(log)) if outcome in ("expected", "unexpected") else 0))


def _headline(outcome: str | None, result: dict, live: bool) -> str:
    """What happened to a configuration, as the page's title says it."""
    if outcome in ("expected", "unexpected"):
        broken = _violated(result.get("error") or "")
        return f"{broken[0].upper()}{broken[1:]} is violated" if broken else "Violated"
    return {"holds": "Holds in every order", "time": "Out of time"}.get(outcome, "Runs" if live else "No verdict yet")


def _why(outcome: str | None, result: dict, expect: str | None, states: int) -> str:
    """The grey line under the title: why the verdict says what it says."""
    if outcome == "holds":
        return "TLC searched every order of messages."
    if outcome == "time":
        return "TLC ran out of time before it searched every order."
    if outcome in ("expected", "unexpected") and states:
        how = "goes on without end and never meets it" if "emporal" in (result.get("error") or "") else "breaks it"
        return f"A behavior of {states} {'state' if states == 1 else 'states'} {how}{', as expected' if outcome == 'expected' else ''}."
    return ""


def _player(check_id: str, name: str) -> dict | None:
    """What the player on a configuration's page needs, None without a counterexample to play."""
    if tla.playable(check_id, name) is not None:
        return None
    text = tla.file_text(check_id, name)
    net = json.loads(tla.file_text(check_id, f"networks/{tla.NETWORK.search(text)[1]}.json"))
    mode = tla.MODE.search(text)[1]
    return {"mode": mode, "example": {"instance": {k: v for k, v in net.items() if k != "numbers"}, "finding": {"kind": "model", "mode": mode, "detail": ""}}}


@router.get("/model-checks/{check_id}/play")
def model_play(check_id: str, name: str = ""):
    """The player stands on the configuration's page: an older link goes there."""
    return RedirectResponse(f"/model-checks/{check_id}/config?name={quote(name)}#play", status_code=303)


@router.get("/model-checks/{check_id}/play/trace")
async def model_play_trace(check_id: str, name: str = ""):
    try:
        return JSONResponse(await run_in_threadpool(tla.play, check_id, name))
    except LookupError as e:
        raise HTTPException(404, str(e)) from None
    except ValueError as e:
        raise HTTPException(400, str(e)) from None


@router.get("/model-checks/{check_id}/log", response_class=Response)
def model_check_log(check_id: str, config: str = "", lines: int = 400):
    try:
        return Response(tla.log(check_id, config, lines), media_type="text/plain; charset=utf-8")
    except LookupError as e:
        raise HTTPException(404, str(e)) from None


@router.get("/model-checks/{check_id}/file", response_class=Response)
def model_check_file(request: Request, check_id: str, name: str, raw: bool = False):
    """A file a check got: a page of the lab, with raw the text alone."""
    entry = _check(check_id)
    try:
        text = tla.file_text(check_id, name)
    except LookupError as e:
        raise HTTPException(404, str(e)) from None
    if raw:
        return Response(text, media_type="text/plain; charset=utf-8")
    return render(request, "model-check-file.html", nav="model-checks", check=entry, name=name, text=text)


@router.post("/model-checks")
async def model_check_start(request: Request):
    """A check of the files uploaded, a ZIP or .tla, .cfg and network .json files, queued as a search is."""
    form = await request.form()
    files: dict[str, str] = {}
    try:
        room = 5 * tla.MAX_BYTES  # a ZIP may hold other files, skipped
        for upload in form.getlist("files"):
            data = await upload.read(room + 1)
            room -= len(data)
            if room < 0:
                raise ValueError(f"The upload is larger than {5 * tla.MAX_BYTES // 1_000_000} MB.")
            name = (upload.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
            if name.endswith(".zip"):
                files |= tla.from_zip(data)
            elif name.endswith(".cfg"):
                files[f"cfg/{name}"] = data.decode("utf-8", errors="replace")
            elif name.endswith(".tla"):
                files[name] = data.decode("utf-8", errors="replace")
            elif name.endswith(".json"):
                files[f"networks/{name}"] = data.decode("utf-8", errors="replace")
        check_id = tla.start(files, str(form.get("spec") or "MC").removesuffix(".tla"), None, float(form.get("hours") or tla.HOURS),
                             by="web interface")
    except ValueError as e:
        return RedirectResponse(with_error("/model-checks", str(e)), status_code=303)
    return RedirectResponse(f"/model-checks/{check_id}", status_code=303)


@router.post("/model-checks/fetch")
async def model_check_fetch(name: str):
    """An archived model check of the index, fetched from Zenodo."""
    line = next((line for line in archive.items_index("check") if line["name"] == name), None)
    try:
        if not line:
            raise ValueError(f"{name} is not in the index of archived model checks")
        await run_in_threadpool(archive.fetch_item, line)
    except ValueError as e:
        return RedirectResponse(with_error("/model-checks", str(e)), status_code=303)
    return RedirectResponse(f"/model-checks/{name}", status_code=303)


@router.post("/model-checks/delete")
def model_checks_delete(request: Request):
    """The checks picked in the list."""
    problems = []
    for check_id in request.query_params.getlist("ids"):
        try:
            tla.delete(check_id)
        except (LookupError, ValueError) as e:
            problems.append(f"{check_id}: {e}")
    target = "/model-checks"
    return RedirectResponse(with_error(target, "Not deleted: " + " ".join(problems)) if problems else target, status_code=303)


@router.post("/model-checks/{check_id}/lab")
def model_to_lab(check_id: str, name: str):
    """Makes the network of a configuration an experiment of the lab and opens it, to start it there."""
    try:
        made = tla.to_lab(check_id, name)
    except (LookupError, ValueError) as e:
        return RedirectResponse(with_error(f"/model-checks/{check_id}/config?name={name}", str(e)), status_code=303)
    return RedirectResponse(f"/experiments/{made}", status_code=303)


@router.post("/model-checks/{check_id}/{action}")
def model_check_action(check_id: str, action: str, hours: str = Form(""), use: str = Form(""), confirm: str = Form("")):
    """Stop, resume, run again, delete, archive, unarchive or the Zenodo step of a model check."""
    try:
        match action:
            case "archive" | "unarchive" | "zenodo":
                _archive_action("check", check_id, action, use, confirm)
            case "stop":
                tla.stop(check_id)
            case "resume":
                tla.resume(check_id, float(hours or 0))
            case "rerun":
                return RedirectResponse(f"/model-checks/{tla.rerun(check_id, float(hours or 0), by='web interface')}", status_code=303)
            case "delete":
                tla.delete(check_id)
                return RedirectResponse("/model-checks", status_code=303)
            case _:
                raise HTTPException(404)
    except (LookupError, ValueError) as e:
        return RedirectResponse(with_error(f"/model-checks/{check_id}", str(e)), status_code=303)
    return RedirectResponse(f"/model-checks/{check_id}", status_code=303)


@router.get("/simulation/{search_id}/{finding_id}", response_class=HTMLResponse)
def case(request: Request, search_id: str, finding_id: int, error: str = ""):
    try:
        entry = simulation.search(search_id)
    except LookupError as e:
        raise HTTPException(404, str(e)) from None
    found = simulation.case_of(entry, finding_id)
    if found is None:
        raise HTTPException(404, f"No case {finding_id} in search {search_id}.")
    if found["case"]["id"] != finding_id:  # a finding of the case, as agents and older links name it
        return RedirectResponse(f"/simulation/{search_id}/{found['case']['id']}", status_code=307)
    example = next(e for e in entry["findings"] if e["id"] == finding_id)
    obgp = [m for m in found["modes"] if m.startswith("obgp")]
    # Large the first OBGP mode that shows the problem, BGP beside it. When only BGP or NS-BGP shows it, that one, beside it the default mode.
    right, left = (obgp[0], "bgp") if obgp else (found["modes"][0], "obgp-rp")
    lab = simulation.played(search_id, finding_id, found["case"]["kind"])
    starred = finding_id in simulation.stars(search_id)
    model = _model(search_id, finding_id, found)
    return render(request, "simulation-case.html", model=model, ladder=_ladder(model, found, lab), nav="simulation", search_id=search_id, search_title=_search_title(entry), finding_id=finding_id, example=example, lab=lab,
                  shown=found["modes"], per_mode=found["case"]["per_mode"], label=simulation.modes_label(found["modes"]),
                  proof=found["case"]["proof"], examples=found["examples"], modes=simulation.MODES, left=left, right=right, error=error,
                  starred=starred, marks_on={"kind": "case", "name": f"{search_id}/{finding_id}"})


def tools(search_id: str, case_id: int) -> dict | None:
    """A case in every tool, as partials/tools.html draws it: its model check, a row per mode, its results in the lab.
    None where the search or the case is gone."""
    try:
        found = simulation.case_of(simulation.search(search_id), case_id)
    except LookupError:
        return None
    if found is None:
        return None
    lab = simulation.played(search_id, case_id, found["case"]["kind"])
    model = _model(search_id, case_id, found)
    return {"model": model, "ladder": _ladder(model, found, lab), "lab": lab, "case_href": f"/simulation/{search_id}/{case_id}",
            "case_title": found["case"]["kind"]}


def network_tools(check_id: str, net: str) -> dict | None:
    """A network of a model check in every tool, as tools gives a case: the case's table where the check was made from
    one, else per mode TLC's verdict, its counterexample to play in the simulator, and the lab's runs with a problem.
    None where the check or the network is gone."""
    try:
        entry = tla.check(check_id)
        cfgs = tla.configs_of(check_id, net)
    except LookupError:
        return None
    if (src := entry.get("source") or {}).get("search"):
        return tools(src["search"], src["case"])
    if not cfgs:
        return None
    results = entry.get("results") or {}
    tlc = {m: {"mode": m, "cfg": c, "result": results.get(c), "current": entry.get("current") == c,
               "error": _violated((results.get(c) or {}).get("error", ""))} for m, c in cfgs.items()}
    lab = simulation.lab_runs(tla.lab_name(check_id, net), None)
    runs = {m["mode"]: m for m in (lab[0]["modes"] if lab else []) if m.get("runs")}
    modes = [m for m in simulation.MODES if m in tlc or m in runs]
    played = src.get("simulator") or {}  # what the simulator saw before the check, at rest

    def sim(m: str) -> dict | None:
        at_rest = {k: n for k, n in (played.get(m) or {}).get("findings", {}).items() if not k.startswith("transient")}
        return {"orders": played[m]["orders"], "shown": max(at_rest.values())} if at_rest else None
    ladder = [{"mode": m, "tlc": tlc.get(m), "sim": sim(m), "lab": runs.get(m),
               "play": tlc[m]["cfg"] if m in tlc and tla.playable(check_id, tlc[m]["cfg"]) is None else None} for m in modes]
    return {"model": {"checks": [entry], "rows": list(tlc.values())}, "ladder": ladder, "lab": lab, "case_href": None,
            "lab_tip": "Runs on real routers with a problem", "sim_known": bool(played)}


def _ladder(model: dict, found: dict, lab: list[dict]) -> list[dict]:
    """One row per mode a tool has a verdict for: TLC's over every order, the simulator's over its orders, the lab's
    over its runs, in the lab's order of modes."""
    per_mode = found["case"]["per_mode"]
    tlc = {r["mode"]: r for r in model["rows"]}
    runs = {m["mode"]: m for m in (lab[0]["modes"] if lab else []) if m.get("runs")}
    modes = [m for m in simulation.MODES if m in per_mode or m in tlc or m in runs]
    return [{"mode": m, "tlc": tlc.get(m), "sim": per_mode.get(m), "lab": runs.get(m)} for m in modes]


def _violated(error: str) -> str:
    """What TLC found violated, by name: an invariant, a temporal property, or its error as it is."""
    if m := re.search(r"Invariant (\w+) is violated", error):
        return m[1]
    return "a temporal property" if "emporal" in error else error.removeprefix("Error: ").rstrip(".")


def _model(search_id: str, case_id: int, found: dict) -> dict:
    """The case in the model: its newest check with a verdict per mode, or why the model cannot take it."""
    checks = tla.for_case(search_id, case_id)
    why = None
    if not checks:
        try:
            tla.model_network(found["case"]["instance"])
            if not tla.model_modes(found["case"]["modes"]):
                why = f"The model has none of the modes {', '.join(found['case']['modes'])}."
            elif tla.spec_source() is None:
                why = "No model check brings network.tla.in and network.cfg.in."
        except ValueError as e:
            why = str(e)
    rows = []
    if checks:
        c = checks[0]
        for m in tla.model_modes(found["case"]["modes"]):
            cfg = f"cfg/case{case_id}-{m}.cfg"
            if cfg not in c["configs"]:  # a check from before the model had the mode
                continue
            r = (c.get("results") or {}).get(cfg)
            rows.append({"mode": m, "cfg": cfg, "result": r, "current": c.get("current") == cfg,
                         "error": _violated((r or {}).get("error", ""))})
    return {"checks": checks, "rows": rows, "why": why}


@router.post("/simulation/{search_id}/{finding_id}/model-check")
def to_model(search_id: str, finding_id: int):
    """Checks the case's network in every order with the newest specification that has network templates."""
    try:
        check_id = tla.from_case(search_id, finding_id, by="web interface")
    except (LookupError, ValueError) as e:
        return RedirectResponse(with_error(f"/simulation/{search_id}/{finding_id}", str(e)), status_code=303)
    return RedirectResponse(f"/model-checks/{check_id}", status_code=303)


@router.post("/simulation/{search_id}/{finding_id}/lab")
def to_lab(search_id: str, finding_id: int):
    """Makes the case an experiment of the lab and opens it, to start it there."""
    try:
        name = simulation.to_lab(search_id, finding_id)
    except (LookupError, ValueError) as e:
        return RedirectResponse(with_error(f"/simulation/{search_id}/{finding_id}", str(e)), status_code=303)
    return RedirectResponse(f"/experiments/{name}", status_code=303)


@router.get("/simulation/{search_id}/{finding_id}/trace")
async def case_trace(search_id: str, finding_id: int, mode: str):
    try:
        return JSONResponse(await run_in_threadpool(simulation.trace, search_id, finding_id, mode))
    except LookupError as e:
        raise HTTPException(404, str(e)) from None
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
    except RuntimeError as e:
        raise HTTPException(502, str(e)) from None
