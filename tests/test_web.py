import re
from datetime import UTC
from pathlib import Path

import pytest

from lab import analysis, config, scenario, topology
from lab.config import Experiment
from lab.web import common
from lab.web.routes import experiments as experiment_pages
from lab.web.routes import results as result_pages


def test_login_is_required(app):
    from fastapi.testclient import TestClient

    assert TestClient(app).get("/topologies", follow_redirects=False).headers["location"] == "/login?next=%2Ftopologies"
    assert TestClient(app).get("/", follow_redirects=False).headers["location"] == "/login"


def test_a_shared_link_opens_after_signing_in_and_only_within_the_lab(app):
    from fastapi.testclient import TestClient

    from lab.web import auth

    auth.set_password("test-password")
    c = TestClient(app)
    to = c.get("/simulation/1/2?mode=bgp", follow_redirects=False).headers["location"]
    assert to == "/login?next=%2Fsimulation%2F1%2F2%3Fmode%3Dbgp"
    assert 'name="next" value="/simulation/1/2?mode=bgp"' in c.get(to).text
    done = c.post("/login", data={"password": "test-password", "next": "/simulation/1/2?mode=bgp"}, follow_redirects=False)
    assert done.headers["location"] == "/simulation/1/2?mode=bgp"
    for evil in ("https://example.com/", "//example.com/x", "/\\example.com", "javascript:alert(1)"):
        out = TestClient(app).post("/login", data={"password": "test-password", "next": evil}, follow_redirects=False)
        assert out.headers["location"] == "/", evil
    wrong = TestClient(app).post("/login", data={"password": "nope", "next": "/results"}, follow_redirects=False)
    assert wrong.headers["location"] == "/login?error=Wrong+password&next=%2Fresults"


@pytest.mark.parametrize("path", [
    "/topologies", "/topologies/new", "/topologies/new?like=bad-gadget", "/topologies/bad-gadget", "/topologies/noble-eu",
    "/scenarios/new?like=smoke-all", "/experiments/new?like=smoke", "/partials/dock", "/scenarios", "/scenarios/new", "/scenarios/smoke-all",
    "/experiments", "/experiments/new", "/experiments/ifip-networking-2026", "/results",
    "/results/ifip-networking-2026", "/results/ifip-networking-2026?tab=replay", "/results/ifip-networking-2026?tab=runs",
    "/results/ifip-networking-2026?tab=details", "/results/ifip-networking-2026?tab=quality", "/settings",
])
def test_pages(client, path):
    page = client.get(path)
    assert page.status_code == 200
    if "partials" not in path:
        title = re.search(r"<title>(.*?)</title>", page.text, re.S).group(1)
        assert title.endswith(" – OBGP Lab") and "<" not in title and "\n" not in title


def test_unknown_pages_are_404(client):
    r = client.get("/topologies/nope", headers={"accept": "text/html"})
    assert r.status_code == 404 and "No topology nope." in r.text


def test_topology_save_as_copy_and_rename(client):
    t = topology.load("bad-gadget")
    body = {"routers": t["routers"], "roles": t["roles"], "source": t["source"]}
    assert client.post("/topologies/save", json={**body, "name": "t-a", "original": "bad-gadget", "mode": "copy"}).status_code == 200
    assert topology.path("bad-gadget").exists() and topology.path("t-a").exists()
    assert client.post("/topologies/save", json={**body, "name": "t-b", "original": "t-a", "mode": "rename"}).status_code == 200
    assert not topology.path("t-a").exists()
    used = client.post("/topologies/save", json={**body, "name": "t-c", "original": "noble-eu", "mode": "rename"})
    assert used.status_code == 422 and "copy" in used.json()["problems"][0]


def test_topology_check_reports_what_saving_would(client):
    t = topology.load("bad-gadget")
    assert client.post("/topologies/check", json={"routers": t["routers"], "roles": t["roles"]}).json() == {"problems": []}
    routers = {**t["routers"], "x": {"asn": "no", "routerId": "1.2.3.4"}}
    assert "x: invalid ASN" in client.post("/topologies/check", json={"routers": routers}).json()["problems"]
    a, b = list(t["routers"])[:2]
    routers = {**t["routers"], a: {**t["routers"][a], "confederation": 65500}, b: {**t["routers"][b], "asn": t["routers"][a]["asn"]}}
    assert any("different confederations" in p for p in client.post("/topologies/check", json={"routers": routers}).json()["problems"])


def test_topology_in_use_is_not_deleted(client):
    client.post("/topologies/noble-eu/delete")
    assert topology.path("noble-eu").exists()


def test_scenario_save_and_preview(client):
    steps = [{"announce": {"rate": 1, "for": 5}}, {"down": {"link": "random"}}, {"up": {}}]
    assert client.post("/scenarios/save", json={"name": "t-s", "original": "", "steps": steps}).json() == {"saved": "t-s"}
    assert scenario.load("t-s").steps[0].kind == "announce"
    preview = client.post("/scenarios/preview", json={"steps": steps, "topology": "bad-gadget"}).json()
    assert preview["problems"] == [] and "1" in preview["targets"]
    bad = client.post("/scenarios/preview", json={"steps": [{"parallel": []}]}).json()
    assert bad["problems"]


def test_experiment_builder(client):
    form = {"name": "t-e", "runs": "2", "seed": "1", "topologies": ["bad-gadget"], "scenarios": ["smoke-drain"],
            "v0_name": "bgp", "v0_ref": "HEAD", "v0_mode": "bgp", "v0_interval": "1.0", "v1_name": "half", "v1_ref": "HEAD", "v1_mode": "random-np",
            "v1_share": "50", "v1_interval": "", "cpus": "2", "memory_mb": "4096", "hold_time": "9", "keepalive": "3", "connect_retry": "5",
            "interval": "0.1", "stable_s": "3", "action": "save"}
    assert client.post("/experiments/save", data=form).json() == {"saved": "t-e"}
    assert [v.interval for v in Experiment.load(config.path("t-e")).variants] == [1.0, None]
    e = config.Experiment.load(config.path("t-e"))
    assert [(v.mode, v.share) for v in e.variants] == [("bgp", None), ("random-np", 0.5)]
    assert e.bgp.hold_time == 9
    assert "4 runs" in client.post("/experiments/estimate", data=form).text
    refused = client.post("/experiments/save", data={**form, "name": "t-f", "v0_ref": "no-such-ref"})
    assert refused.status_code == 422 and "unknown git ref" in refused.json()["problems"][0]
    # The checkboxes send the page's order: saving again keeps the file's, a new topology goes last.
    saved = client.post("/experiments/save", data={**form, "topologies": ["germany50", "bad-gadget"], "original": "t-e", "memory_mb": "16384"})
    assert saved.json() == {"saved": "t-e"}
    assert Experiment.load(config.path("t-e")).topologies == ["bad-gadget", "germany50"]


def test_settings(client):
    from lab import notify

    hook = "https://discord.com/api/webhooks/123/secret-token"
    assert "error" in client.post("/settings/notify", data={"discord": "https://example.org/x"}, follow_redirects=False).headers["location"]
    client.post("/settings/notify", data={"discord": hook})
    client.post("/settings/notify", data={"discord": ""})  # an empty field keeps it
    assert notify.load() == {"discord": hook, "lab": "http://testserver"}
    page = client.get("/settings").text
    assert "secret-token" not in page and "webhooks/123/…" in page
    client.post("/settings/notify", data={"action": "off"})
    assert notify.load() == {}
    wrong = client.post("/settings/password", data={"current": "nope", "new": "long-enough", "repeat": "long-enough"}, follow_redirects=False)
    assert "wrong" in wrong.headers["location"]
    # As at the sign-in, a wrong password slows down the next attempt.
    again = client.post("/settings/password", data={"current": "test-password", "new": "long-enough", "repeat": "long-enough"}, follow_redirects=False)
    assert "wait" in again.headers["location"]
    from lab.web.routes import login
    login.throttle.failures.clear()
    client.post("/settings/password", data={"current": "test-password", "new": "long-enough", "repeat": "long-enough"})
    from lab.web import auth
    assert auth.check_password("long-enough", auth.load())


def test_new_topologies(client):
    assert 'value="bad-gadget-copy"' in client.get("/topologies/new?like=bad-gadget").text
    r = client.post("/topologies/save", json={"name": "t-empty", "original": "", "routers": {}, "roles": {}})
    assert r.status_code == 200 and topology.load("t-empty")["routers"] == {}


def test_forms_return_to_the_page_they_came_from(client):
    r = client.post("/results/ifip-networking-2026/stop", headers={"referer": "http://testserver/topologies?x=1"}, follow_redirects=False)
    assert r.headers["location"] == "/topologies?x=1"


def test_the_assets_are_served_without_sign_in(app):
    from fastapi.testclient import TestClient

    r = TestClient(app).get("/assets/mark.svg")
    assert r.status_code == 200 and r.headers["content-type"].startswith("image/svg")


def test_a_first_start_sets_an_initial_password_to_change(app, lab_files):
    from fastapi.testclient import TestClient

    from lab.web import auth

    auth.file().unlink(missing_ok=True)
    file = Path(auth.initialize())
    assert file.stat().st_mode & 0o777 == 0o600 and auth.initialize() is None  # only once
    c = TestClient(app)
    assert "initial password" in c.get("/login").text
    c.post("/login", data={"password": file.read_text().strip()})
    assert c.get("/topologies", follow_redirects=False).headers["location"] == "/settings"
    assert "Discord" not in c.get("/settings").text
    assert c.get("/partials/dock", headers={"HX-Request": "true"}).status_code == 204
    new = {"current": file.read_text().strip(), "new": "a-password-of-mine", "repeat": "a-password-of-mine"}
    assert "Password changed" in c.post("/settings/password", data=new).text  # and still signed in
    assert not file.exists() and not auth.must_change(auth.load())


def test_only_private_results_that_do_not_run_are_deleted(client, lab_files, monkeypatch):
    import json

    from lab import cluster, results

    e = Experiment.load(config.path("lab-smoke"))
    path = results.PRIVATE / "t-delete"
    path.mkdir(parents=True)
    (path / "dataset.json").write_text(json.dumps({"experiment": e.model_dump(mode="json"), "commits": {}, "created": "2026-01-01"}))
    delete = lambda: client.post("/results/t-delete/delete", follow_redirects=False).headers["location"]
    (path / "manifest.json").write_text("{}")
    assert "Unarchive+it+first" in delete() and path.exists()
    (path / "zenodo.json").write_text('{"id": 1}')
    assert "on+Zenodo" in delete()
    (path / "zenodo.json").unlink()
    (path / "manifest.json").unlink()
    monkeypatch.setattr(cluster, "holder", lambda: "t-delete")
    assert "Stop+it+first" in delete()
    monkeypatch.setattr(cluster, "holder", lambda: None)
    assert delete() == "/results" and results.Dataset.find("t-delete") is None
    legacy = results.Dataset.find("ifip-networking-2026")
    assert legacy.state == "legacy" and "the+paper" in client.post("/results/ifip-networking-2026/delete", follow_redirects=False).headers["location"]


def test_results_of_an_older_format_are_listed_and_deleted(client, lab_files):
    import json

    from lab import results

    path = results.PRIVATE / "t-old"
    path.mkdir(parents=True)
    (path / "dataset.json").write_text(json.dumps({"experiment": {"timing": {"announce": 10}}, "created": "2025-01-01"}))
    assert "t-old" in client.get("/results").text
    client.post("/results/t-old/delete", headers={"referer": "http://testserver/results"})
    assert not path.exists()


def test_a_deleted_result_ends_its_polling(client):
    r = client.get("/results/nope/partials/header", headers={"HX-Request": "true"})
    assert r.status_code == 286 and r.headers["HX-Redirect"] == "/results"


def test_checks_are_a_metric_only_of_results_with_checks(client):
    page = client.get("/results/ifip-networking-2026?tab=table").text
    assert "Full reach" in page and ">Checks<" not in page
    assert client.get("/results/ifip-networking-2026/partials/table?metric=checks").status_code in (200, 286)  # falls back


def test_results_export_for_papers(client):
    summary = client.get("/results/ifip-networking-2026/summary.csv")
    assert summary.status_code == 200 and "attachment" in summary.headers["content-disposition"]
    head, first = summary.text.splitlines()[:2]
    assert head.startswith("topology,scenario,variant,runs,checks_passed,checks_runs,convergence_s_median") and first.split(",")[0] in ("germany50", "bad-gadget", "noble-eu")
    series = client.get("/results/ifip-networking-2026/series.csv?topology=germany50&scenario=full-drain-60").text
    assert series.splitlines()[0] == "t_s,variant,metric,median,ci_low,ci_high,ci_level,router_min,router_max" and ",bgp,paths," in series


def test_runs_lead_to_their_replay(client):
    runs = client.get("/results/ifip-networking-2026?tab=runs").text
    assert "?tab=replay&topology=germany50&scenario=fill-30&run=2&variant=obgp" in runs
    replay = client.get("/results/ifip-networking-2026?tab=replay&topology=germany50&scenario=fill-30&run=2&variant=obgp").text
    assert '<option value="2" selected>' in replay


def test_progress_tells_how_many_runs_are_done(client):
    progress = client.get("/results/ifip-networking-2026/progress").json()
    assert set(progress) == {"done", "state"} and isinstance(progress["done"], int)


def test_the_builder_tells_how_many_routers_a_mix_gives_obgp(client):
    form = {"name": "t-m", "runs": "1", "seed": "1", "topologies": ["adversarial"], "scenarios": ["class-withdraw"],
            "v0_name": "h", "v0_ref": "HEAD", "v0_mode": "hybrid-rp", "v1_name": "r", "v1_ref": "HEAD", "v1_mode": "random-np", "v1_share": "50",
            "cpus": "2", "memory_mb": "4096", "hold_time": "9", "keepalive": "3", "connect_retry": "5", "interval": "0.1", "stable_s": "3"}
    page = client.post("/experiments/estimate", data=form).text
    assert "h: OBGP with refresh pruning on 1 of 9 on adversarial, as the topology marks them" in page
    assert "r: OBGP without pruning on 4 of 9 on adversarial, drawn anew for every run" in page


def test_two_results_compare(client):
    page = client.get("/results/compare?a=ifip-networking-2026&b=ifip-networking-2026&topology=germany50&metric=rib_mean")
    assert page.status_code == 200 and "The same setup, code and files." in page.text and "78 →</span> 78" in page.text
    assert client.get("/results/compare?a=ifip-networking-2026&b=nothing").status_code == 404


def test_a_broken_scenario_does_not_break_the_list(client, lab_files):
    scenario.path("broken").write_text("name: broken\nsteps:\n  - nonsense: {}\n")
    page = client.get("/scenarios")
    assert page.status_code == 200 and "/scenarios/broken/delete" in page.text


def test_static_files_carry_a_version_of_their_content(client):
    page = client.get("/topologies").text
    assert "/static/app.css?v=" in page and 'data-icons="/static/icons.svg?v=' in page


def test_the_limits_of_the_measurements_are_named(client, monkeypatch):
    groups = [{"topology": "t", "scenario": "s", "variant": "v",
               "metrics": {"sample_hz": {"min": 2.0}, "sample_hz_min": {"min": 1.2}, "host_cpu_max": {"max": 0.97}}}]
    monkeypatch.setattr(analysis, "summary", lambda dataset: groups)
    d = type("D", (), {"experiment": type("E", (), {"sampling": type("S", (), {"interval": 0.1})(), "variants": [], "sampling_of": lambda self, v: self.sampling})(), "keys": lambda self: [], "status": {}})()
    s = analysis.integrity(d)
    assert s["slow"] == [{"topology": "t", "scenario": "s", "variant": "v", "oscillating": False, "hz": 1.2, "resolution": 1.667}] and s["low"] == 1.2 and s["high"] == 2.0
    assert s["busy"] == [{"topology": "t", "scenario": "s", "variant": "v", "oscillating": False, "cpu": 0.97}] and s["images"] == {}
    assert s["noise"] is None  # a host of its own
    groups[0]["metrics"]["host_others_mean"] = {"median": 0.04, "max": 0.12}
    assert analysis.integrity(d)["noise"] == {"median": 0.04, "max": 0.12}
    groups[0]["metrics"]["oscillates"] = {"median": 1, "min": 1, "max": 1, "n": 1}
    assert analysis.integrity(d)["busy"][0]["oscillating"]  # the cause the page names


def test_run_all_queues_the_checks_first_and_leaves_out_what_does_not_fit(client, monkeypatch):
    from lab import cluster
    from lab.web import app as web

    monkeypatch.setattr(cluster, "capacity", lambda: {"cpus": 16, "memory_mb": 32000})
    queued = []
    monkeypatch.setattr(web.jobs, "enqueue", queued.append)
    page = client.get("/experiments").text
    assert "Run all" in page and re.search(r"4 experiments and \d+ topologies left out", page)  # internet-dfz, -scale, performance-scale, upstream-compare, germany50 and more
    assert client.post("/experiments/run-all", follow_redirects=False).status_code == 303
    names = [q.rsplit("-", 2)[0] for q in queued]
    assert names[:2] == ["lab-smoke", "lab-calibration"]
    labs = [n.startswith("lab-") for n in names]
    assert labs == sorted(labs, reverse=True)  # every check of the lab before the experiments
    assert "ifip-networking-2026" in names and "internet-dfz" not in names
    assert "internet-scale" not in names and "behaviour-failures" in names  # below its minimum, and what does not fit
    for which, lab in (("lab", True), ("experiments", False)):
        queued.clear()
        client.post("/experiments/run-all", data={"which": which}, follow_redirects=False)
        assert queued and all(q.startswith("lab-") == lab for q in queued)


def test_the_builder_names_the_topologies_this_host_leaves_out(monkeypatch):
    from lab import cluster

    e = config.Experiment.load(config.path("internet-scale"))
    monkeypatch.setattr(cluster, "fit", lambda e: cluster.Fit(e.cluster, 128, 4096, {"core-256": ["256 routers"]}, len(e.topologies)))
    notes = experiment_pages.host_notes(e)
    assert "core-256 needs 256 routers." in notes and "so the experiment runs without it." in notes
    monkeypatch.setattr(cluster, "fit", lambda e: cluster.Fit(e.cluster, 128, 4096, {}, len(e.topologies)))
    assert 'class="hidden"' in experiment_pages.host_notes(e)


def test_runs_are_counted_once_by_their_problems():
    at = lambda run, **p: {"topology": "t", "variant": "v", "scenario": "s", "run": run, **p}
    found = [at(1, kind="check", predicted=True), at(1, kind="check", predicted=True), at(2, kind="check", predicted=False)]
    assert result_pages.runs_of(found, lambda p: p["predicted"] is True) == {("t", "v", "s", 1)}
    assert len(result_pages.runs_of(found, lambda p: p["kind"] == "check")) == 2


def test_the_table_names_its_methods_and_shows_the_ci(client):
    page = client.get("/results/ifip-networking-2026?tab=table&metric=rib_mean").text
    assert "data-range" in page and "order statistics" in page and "95 % needs 6 runs" in page  # five runs
    page = client.get("/results/ifip-networking-2026?tab=table&metric=rib_mean&baseline=bgp").text
    assert "Wilcoxon" in page and "Hodges–Lehmann" in page  # in the tooltips of the cells


def test_picked_results_are_run_again_once_per_experiment_and_deleted(client, monkeypatch):
    from lab import results
    from lab.web import app as web

    queued = []
    monkeypatch.setattr(web.jobs, "enqueue", queued.append)
    e = config.Experiment.load(config.path("lab-smoke"))
    a, b = results.Dataset.new_name(e), None
    results.Dataset.create(e, a)
    b = a + "-b"
    results.Dataset.create(e, b)
    r = client.post(f"/results/run-again?names={a}&names={b}&names=ifip-networking-2026", follow_redirects=False)
    assert r.status_code == 303 and len(queued) == 2
    assert queued[0].startswith("lab-smoke-") and queued[1].startswith("ifip-networking-2026-")
    r = client.post(f"/results/delete?names={a}&names={b}&names=ifip-networking-2026", follow_redirects=False)
    assert "Not+deleted" in r.headers["location"] and "ifip-networking-2026" in r.headers["location"]
    assert not results.Dataset.find(a) and not results.Dataset.find(b) and results.Dataset.find("ifip-networking-2026")


def test_the_scenario_editor_loads_only_the_topology_it_shows(client):
    page = client.get("/scenarios/smoke-all").text
    assert len(page) < 100_000 and '"routers"' not in page.split('id="topologies-data">')[1].split("</script>")[0]
    data = client.get("/topologies/bad-gadget/data").json()
    assert set(data) == {"routers", "roles"} and "aachen" in data["routers"]
    assert client.get("/topologies/nothing/data").status_code == 404


def test_the_dock_sends_the_parts_of_a_waiting_result_when_it_is_opened(client, monkeypatch):
    from lab import results
    from lab.web import app as web

    ifip = results.Dataset.find("ifip-networking-2026")
    monkeypatch.setattr(web.jobs, "active", lambda: None)
    monkeypatch.setattr(web.jobs, "queue", lambda: ["ifip-networking-2026"])
    dock = client.get("/partials/dock").text
    assert 'hx-get="/partials/dock/parts/ifip-networking-2026"' in dock and "dock-run-completed" not in dock
    parts = client.get("/partials/dock/parts/ifip-networking-2026").text
    # As in the runs of the result: BGP on the bad gadget ends without rest.
    finished = sum(parts.count(f"dock-run-{s}") for s in ("completed", "allowed", "open", "unjudged", "failed", "unmeasured", "error"))
    assert finished == len(ifip.statuses()) > 0
    # Without predictions nothing is green: done runs and problems alike are not predictable.
    assert "dock-run-unjudged" in parts and "dock-run-open" in parts and "dock-run-completed" not in parts


def test_one_toggle_chooses_interval_or_router_spread(client):
    table = client.get("/results/ifip-networking-2026?tab=table&metric=rib_mean").text
    assert 'name="band-table"' in table and 'data-range="ci"' in table and 'data-range="routers"' in table
    assert 'value="none"' in table and "93.8 %, 5 runs" in table  # the level in the tooltip of Interval
    charts = client.get("/results/ifip-networking-2026?tab=charts").text
    assert 'name="band-charts"' in charts and "data-spread" not in charts


def test_a_choice_that_gives_nothing_is_greyed_out(client):
    times = client.get("/results/ifip-networking-2026?tab=table&metric=settle_s").text
    assert 'value="routers" data-band disabled' in times and 'value="ci" data-band disabled' not in times  # five runs give an interval
    sizes = client.get("/results/ifip-networking-2026?tab=table&metric=rib_mean").text
    assert 'value="routers" data-band disabled' not in sizes


def test_a_bgp_that_oscillates_never_settles_and_says_so(client):
    page = client.get("/results/ifip-networking-2026?tab=table&topology=bad-gadget&metric=settle_s").text
    assert ">never</span>" in page and "Routes kept changing to the end of every run" in page


def test_values_beside_a_never_are_best_even_when_equal(client):
    page = client.get("/results/ifip-networking-2026?tab=table&topology=bad-gadget&metric=settle_s").text
    row = next(r for r in page.split("<tr") if "scenario=fill-30&" in r or "scenario=fill-30\"" in r)
    values = re.findall(r'class="([^"]*)" data-value', row)  # the values; their ranges carry the same badge, hidden
    best, never = sum("bg-emerald-100" in c for c in values), row.count(">never</span>")
    assert never == 1 and best == 1 and "bg-rose-100" in row  # OBGP best, the never of BGP worst


def test_values_that_look_the_same_compare_the_same():
    assert common.shown(0.004, "hold_churn") == common.shown(0.0, "hold_churn") == 0
    assert common.shown(2.04, "settle_s", 1) == 2.0 and common.shown(None, "settle_s") is None


def test_sizes_are_neither_best_nor_worst(client):
    sizes = client.get("/results/ifip-networking-2026?tab=table&metric=rib_mean").text
    assert not any("bg-emerald-100" in c or "bg-rose-100" in c for c in re.findall(r'class="([^"]*)" data-value', sizes))


def test_compare_names_what_only_one_has_and_says_when_nothing_is_shared():
    from lab import results

    ifip = results.Dataset.find("ifip-networking-2026")
    c = result_pages.comparison(ifip, ifip, ifip.experiment.topologies[0], "rib_mean")
    assert c["rows"] and not [d for d in c["differences"] if "only in one" in d[0]]
    assert result_pages.SETTING_NAMES["memory_mb"] == "memory, MiB"


def test_a_listing_fits_its_width():
    from lab.web.common import listing

    assert listing(["bgp", "obgp", "obgp-hard", "obgp-np", "obgp-paper"]) == "bgp, obgp, obgp-hard, …"
    assert listing(["sim-export-filter-obgp-hard-unreachable", "x"]) == "sim-export-filter-obgp-hard…"
    assert all(len(listing(names)) <= 28 + 3 for names in (["a" * 40], ["a" * 10] * 9))


def test_settings_say_whether_docker_runs(client, monkeypatch):
    from lab import host

    monkeypatch.setattr(host, "docker_running", lambda: False)
    page = client.get("/partials/cluster").text
    assert "Docker stopped" in page


def test_runs_say_whether_they_came_to_rest_and_how_they_were_sampled(client):
    from lab.results import Dataset

    d = Dataset.find("ifip-networking-2026")
    rows = result_pages.sampling_table(d)
    assert {r["variant"] for r in rows} == {"bgp", "obgp"} and all(r["runs"] and r["set_hz"] > 0 for r in rows)
    run = rows[0]["runs"][0]  # every run traceable: its slowest router, its longest gap
    assert run["slowest_router"] and run["gap"] > 0 and run["resolution"] == 2 / run["slowest"]
    assert [r["limit"] for r in rows] == sorted((r["limit"] for r in rows), reverse=True)  # at the limit first
    metrics = analysis.run_summary(d)
    key = next(k for k in d.keys() if d.is_done(k) and str(k) in metrics and metrics[str(k)].get("oscillates") == 1)
    facts = result_pages.run_facts(d, key, d.run(key), metrics[str(key)])
    assert facts["settled"] is False and facts["facts"][0].startswith("Sampling: ")  # the title says it did not come to rest
    assert result_pages.run_facts(d, key, {"status": "error"}, {}) == {"settled": None, "allowed": False, "facts": []}
    assert result_pages.run_facts(d, key, {"status": "error", "message": "routers of t did not become ready"}, {})["facts"] == ["routers of t did not become ready"]
    runs = client.get("/results/ifip-networking-2026?tab=runs").text
    assert "Routes still change at the end" in runs and "Rest: after" in runs
    k = next(k for k in d.keys() if d.is_done(k))
    rate = analysis.series(d, k.topology, k.variant, k.scenario)["metrics"]["sample_rate"]  # every second, slowest to fastest router
    assert any(x is not None for x in rate["median"]) and all(lo <= hi for lo, hi in zip(rate["min"], rate["max"]) if lo is not None)
    quality = client.get("/results/ifip-networking-2026?tab=quality").text
    assert 'data-metrics="quality"' in quality
    assert "Measurement quality" in quality and "Slowest router" in quality and "Run 1" in quality


def test_starting_from_the_list_of_experiments_stays_there(client, monkeypatch):
    monkeypatch.setattr("lab.web.routes.experiments.start", lambda name: "r-1")
    assert client.post("/experiments/lab-smoke/start?stay=1", follow_redirects=False).headers["location"] == "/experiments"
    assert client.post("/experiments/lab-smoke/start", follow_redirects=False).headers["location"] == "/results/r-1"


def test_problems_of_several_routers_read_as_one():
    from lab.web.common import problems

    assert problems(["r1 misses 1 of 1 prefixes", "r2 misses 1 of 1 prefixes", "r3 holds 2 prefixes",
                     "10.0.0.0/24: AS 2 offers 2 different paths"]) == [
        "r1, r2 miss 1 of 1 prefixes", "r3 holds 2 prefixes", "10.0.0.0/24: AS 2 offers 2 different paths"]
    # Many routers: the first five, the rest counted, so that no tooltip or cell grows with the topology.
    assert problems([f"as{i} misses 1 of 1 prefixes" for i in range(8)]) == ["as0, as1, as2, as3, as4 and 3 more miss 1 of 1 prefixes"]


def test_a_file_that_does_not_load_says_what_is_wrong_where():
    from lab.web.common import load_problem

    with pytest.raises(ValueError) as error:
        scenario.parse({"name": "x", "steps": [{"expect": {"router": "all", "may_fail": ["hybrid-hp"]}}]})
    assert load_problem(error.value) == "step 1 may_fail: hybrid-hp is mixed, name its pure mode obgp-hp"


def test_a_host_at_its_limit_is_one_line_with_a_link_to_the_details(client, monkeypatch):
    where = {"topology": "t", "scenario": "s", "oscillating": True}
    limits = {"set": 10.0, "low": 2.63, "high": 5.1, "busy": [{**where, "variant": "bgp", "cpu": 0.94}],
              "slow": [{**where, "variant": "bgp-1hz", "hz": 2.63}], "shifting": [], "images": {}, "noise": None, "skipped": {}, "limit": None}
    monkeypatch.setattr(analysis, "integrity", lambda dataset: limits)
    html = common.templates.env.get_template("partials/result-header.html").render(
        integrity=limits, result=type("R", (), {"name": "r-1", "meta": {}, "state": "private", "zenodo": {}, "kept": lambda self: None})(), experiment=type("E", (), {"name": "e", "description": ""})(),
        status={}, failed={}, source=None, problems=[])
    line = " ".join(html.split("Limits of the measurements")[1].split("</li>")[0].split())
    assert "Host at its limit in bgp and bgp-1hz (oscillating): up to 94 % CPU, 2.6 Hz instead of 10 Hz." in line
    assert "tab=quality" in line

    def notice(variants: list[str], slow: list[str]) -> str:
        lim = {**limits, "busy": [], "slow": [{**where, "oscillating": False, "variant": v, "hz": 8.6} for v in slow]}
        html = common.templates.env.get_template("partials/result-header.html").render(
            integrity=lim, result=type("R", (), {"name": "r-1", "meta": {}, "state": "private", "zenodo": {}, "kept": lambda self: None})(),
            experiment=type("E", (), {"name": "e", "description": "", "variants": variants})(), status={}, failed={}, source=None, problems=[])
        return " ".join(html.split("Limits of the measurements")[1].split("</li>")[0].split())
    # Every variant: none named. More than three: counted.
    names = [f"v{i}" for i in range(10)]
    assert "Slow sampling: 8.6 Hz instead of 10 Hz." in notice(names, names)
    assert "Slow sampling in 4 of 10 variants: 8.6 Hz" in notice(names, names[:4])
    assert "Slow sampling in v0, v1 and v2: 8.6 Hz" in notice(names, names[:3])


def test_every_experiment_saves_unchanged_through_the_builder():
    from starlette.datastructures import FormData


    for path in sorted(config.ROOT.joinpath("experiments").glob("*.yaml")):
        e = Experiment.load(path)
        v = experiment_pages.builder_values(e)
        form = [(k, str(v[k])) for k in ("name", "description", "runs", "seed", "cpus", "memory_mb", "memory_min_mb", "router_limit_mb", "hold_time",
                                          "keepalive", "connect_retry", "mrai", "refresh", "procs", "interval", "stable_s", "profile_s", "profile_routers", "record_routers")]
        form += [("paths", "on")] if v["paths"] else []
        form += [("topologies", t) for t in v["topologies"]] + [("scenarios", s) for s in v["scenarios"]]
        form += [("paired", "on")] if v["paired"] else []
        form += [("graceful_restart", "on")] if v["graceful_restart"] else []
        for i, x in enumerate(v["variants"]):  # as the template fills the row
            form += [(f"v{i}_name", x["name"]), (f"v{i}_ref", x["ref"]), (f"v{i}_mode", x["mode"]),
                     (f"v{i}_share", str(round(x["share"] * 100)) if x["share"] else "50"), (f"v{i}_interval", str(x["interval"] or "")),
                     (f"v{i}_refresh_delay", str(x["refresh_delay"] or ""))] + ([(f"v{i}_per_neighbor", "on")] if x["per_neighbor"] else [])
        for i, w in enumerate(v["sweeps"]):
            form += [(f"s{i}_scenario", w["scenario"]), (f"s{i}_param", w["param"]), (f"s{i}_values", w["values"])]
        form += [(f"primary_{k}", ", ".join(x) if isinstance(x, list) else x) for k, x in (v["primary"] or {}).items()]
        form += [(f"speed_{k}", ", ".join(x) if isinstance(x, list) else str(x)) for k, x in (v["speed"] or {}).items()]
        assert experiment_pages.parse_builder(FormData(form)).model_dump() == e.model_dump(), path.name


def test_axis_ceiling_is_a_round_value_above_the_data():
    assert common.ceiling([0.013, 0.021], 1, 0.01) == 0.05
    assert common.ceiling([0.0], 1, 0.01) == 0.01
    assert common.ceiling([0.7], 0.5, 0.01) == 0.5
    assert common.ceiling([40 * 1024, 41 * 1024], 1007 * 1024, 1024, 1024) == 50 * 1024


def test_host_charts_scale_to_their_data_with_a_chart_of_the_gpus(monkeypatch):
    series = {"seconds": 600, "window": "5m", "split": True, "busy": [0.01, 0.03], "lab": [0.0, 0.01], "others": [0.01, 0.02],
              "memory_mb": [40 * 1024, 42 * 1024], "lab_mb": [0, 1024], "gpu": [0.1, 0.3]}
    monkeypatch.setitem(common.templates.env.globals, "host_series", lambda window="5m": series)
    machine = {"busy": 0.02, "lab": 0.01, "others": 0.01, "threads": 255, "total_mb": 1007 * 1024,
               "memory_mb": 42 * 1024, "lab_mb": 1024, "gpus": [{"name": "RTX", "util": 30, "memory_mb": 1024, "total_mb": 24576}]}
    limits = {"cpus": 128, "headroom": 8, "per_cpu": 4, "memory_mb": 512 * 1024, "keep_mb": 32 * 1024, "by_memory": 600}
    html = common.templates.get_template("partials/lab.html").render(
        machine=machine, limits=limits, max_routers=512, cluster_state={"status": "Running"})
    assert "min 1.0, max 3.0 %" in html and "min 40, max 42 GiB" in html and "min 10, max 30 %" in html
    # A large host shows small shares with a decimal, the lab in busy threads against its own.
    assert "2.0 <span" in html and "2.6 of 128" in html
    assert ">5 %</div>" in html and ">50 GiB</div>" in html and ">50 %</div>" in html
    assert "stroke-dasharray" not in html
    # Within half of the lab's budget the axis takes it in: its dashed line shows, as at 50 % of a host the lab may half use.
    busy = {**series, "busy": [0.3, 0.5], "lab": [0.29, 0.49], "others": [0.01, 0.01]}
    monkeypatch.setitem(common.templates.env.globals, "host_series", lambda window="5m": busy)
    html = common.templates.get_template("partials/lab.html").render(
        machine=machine, limits={**limits, "cpus": 128}, max_routers=512, cluster_state={"status": "Running"})
    assert "stroke-dasharray" in html
    assert 'aria-label="GPU over the last minutes"' in html and "lg:grid-cols-3" in html and "1.0 of 24 GiB" in html
    assert html.count("ml-auto") == 1  # the windows and the badge of the cluster, on the right
    assert html.count("hx-get=\"/partials/lab?host=") == 4 and 'aria-pressed="true"' in html


def test_the_live_view_shows_the_run_its_phase_its_routes_and_what_is_wrong():
    from datetime import datetime, timedelta
    from types import SimpleNamespace

    e = Experiment.model_validate({"name": "x", "runs": 10, "variants": [{"name": "bgp", "mode": "bgp"}, {"name": "obgp-rp", "mode": "obgp-rp"}],
                                   "topologies": ["germany50"], "scenarios": ["link-failure"]})
    # Routes rise, fall after a failure and stay below their peak; the updates stop 5 s before the last sample.
    live = [{"t": float(t), "destinations": d, "paths": 3 * d, "updates_rx": float(min(t, 15) * 20)}
            for t, d in enumerate([0, 10, 30, 50, 50, 50, 40, 40, 44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 44])]
    status = {"state": "running", "total": 40, "done": 13, "errors": 1, "current": "germany50/obgp-rp/link-failure#4",
              "run_started": (datetime.now(UTC) - timedelta(seconds=90)).isoformat(timespec="seconds"), "phase": "until stable",
              "attempt": 2, "attempts": 3, "failure": "router r12 did not start", "live": live}
    r = common.live_run(status, e)
    assert (r["topology"], r["variant"], r["scenario"], r["repetition"], r["repetitions"]) == ("germany50", "obgp-rp", "link-failure", "4", 10)
    assert r["tone"] == "rest" and r["quiet_s"] == 5 and r["updates_s"] == 10.0 and r["peak"] == 50 and "chart" not in r
    active = SimpleNamespace(name="x-1", status=status, experiment=e)
    html = common.templates.get_template("partials/lab.html").render(active=active, left_s=600, active_ends=None, machine=None)
    for part in ("germany50, obgp-rp, link-failure, run 4 of 10&#10;", "Waiting for rest", "quiet for 5 s",
                 "Attempt 2 of 3.", "Attempt 1: router r12 did not start", "1 run broke off with an error",
                 ">Destinations</dt>", "Highest in this run: 50", "Run <span class=\"font-medium tabular-nums\">14</span>", "10 min left"):
        assert part in html, part
    assert "<svg" not in html.split('aria-label="Running result"')[1].split("</section>")[0]
    # Waiting for the cluster before the routers sample: violet, no numbers, no problem.
    waiting = {**status, "phase": "waiting for the cluster: not ready", "live": [], "attempt": 1, "errors": 0}
    html = common.templates.get_template("partials/lab.html").render(active=SimpleNamespace(name="x-1", status=waiting, experiment=e), left_s=None, machine=None)
    assert "bg-violet-100" in html and "Destinations</dt>" not in html and "notice-check" not in html and "1 min 30 s" in html
    # How far a deploy got.
    deploying = common.live_run({**status, "phase": "deploying", "deploy": {"running": 120, "total": 128, "ready": 30}}, e)
    assert deploying["phase"] == "Deploying the routers, 120 of 128 running, 30 ready"


def test_times_are_marked_best_or_worst_only_beyond_their_resolution(client):
    def row(topology, scenario):
        page = client.get(f"/results/ifip-networking-2026?tab=table&topology={topology}&metric=settle_s").text
        return page.split(f"scenario={scenario}\"", 1)[1].split("</tr>", 1)[0]
    assert "bg-emerald-100" not in row("germany50", "full-drain-60")  # 5 against 4 s, exact to 2 s
    assert "bg-emerald-100" in row("noble-eu", "full-drain-60") and "bg-rose-100" in row("noble-eu", "full-drain-60")  # 2 against 36 s


def test_the_table_names_the_primary_comparison_and_corrects_it_by_holm(client, lab_files):
    import json
    import shutil

    from lab import results

    source = results.Dataset.find("ifip-networking-2026").path
    target = results.PRIVATE / "t-primary"
    shutil.copytree(source, target)
    meta = json.loads((target / "dataset.json").read_text())
    meta["experiment"]["primary"] = {"metric": "rib_mean", "variant": "obgp", "baseline": "bgp"}
    (target / "dataset.json").write_text(json.dumps(meta))
    found = analysis.primary(results.Dataset(target))  # a result before 2026-11 names one variant
    assert found["variants"] == ["obgp"] and found["tested"] == 27 and found["significant"] == 0  # five pairs: p is at least 0.0625
    assert all(c["holm"] >= c["p"] for c in found["cells"] if "holm" in c)
    page = client.get("/results/t-primary?tab=table&topology=noble-eu&metric=rib_mean&baseline=bgp").text
    assert "Primary comparison:" in page and "0 of 27 cells significant at 5 % after Holm per variant" in page and "Holm p: " in page


def test_the_primary_comparison_takes_every_variant_but_the_baseline_on_the_same_ground():
    p = config.Primary(metric="hold_churn", baseline="bgp")
    assert p.compared(["bgp", "obgp-rp", "obgp-paper"]) == ["obgp-rp", "obgp-paper"]
    assert config.Primary(metric="hold_churn", variants=["obgp-paper"], baseline="bgp").compared(["bgp", "obgp-rp", "obgp-paper"]) == ["obgp-paper"]
    assert config.Primary.model_validate({"metric": "m", "variant": "obgp", "baseline": "bgp"}).variants == ["obgp"]


def test_slow_work_does_not_hold_up_other_requests(client, monkeypatch):
    """Async handlers do their work in the thread pool: a slow generator, estimate or import must
    not keep the event loop from answering others, the watchdog's /login among them."""
    import threading
    import time

    from lab import generate

    monkeypatch.setattr(generate, "generate", lambda *a, **kw: time.sleep(1.5) or ["slow"])
    with client:  # one event loop for both requests
        slow = threading.Thread(target=lambda: client.post("/topologies/generate", data={"model": "x", "sizes": "3"},
                                                           follow_redirects=False))
        slow.start()
        time.sleep(0.2)
        began = time.monotonic()
        assert client.get("/login").status_code == 200
        waited = time.monotonic() - began
        slow.join()
    assert waited < 0.5


def test_a_time_of_day_carries_its_moment_for_the_readers_time_zone():
    from datetime import datetime, timedelta

    shown = str(common.clock(datetime(2026, 10, 31, 5, 38, tzinfo=UTC) + timedelta(days=3)))
    assert shown.startswith('<time datetime="') and "data-clock" in shown and shown.endswith("</time>")
    assert ">Tue " in shown  # another day than today names its weekday
    # A week or more away the weekday alone would name another week: the date too.
    soon, later = datetime.now(UTC) + timedelta(days=3), datetime.now(UTC) + timedelta(days=8)
    assert f">{soon.astimezone():%a %H:%M}<" in str(common.clock(soon))
    assert f">{later.astimezone():%a} {later.astimezone().day} {later.astimezone():%b %H:%M}<" in str(common.clock(later))


def test_queued_work_starts_a_switched_off_cluster_only_when_the_person_agreed(client, monkeypatch):
    from lab.web import app as web

    started = []
    monkeypatch.setattr("lab.web.routes.experiments.start", lambda name: "r-1")
    monkeypatch.setattr("lab.web.routes.experiments.cluster.manually_stopped", lambda: True)
    monkeypatch.setattr(web.jobs.cluster_control, "request", lambda action, values=None: started.append(action))
    client.post("/experiments/lab-smoke/start?stay=1", follow_redirects=False)
    assert started == []
    client.post("/experiments/lab-smoke/start?stay=1", data={"start_cluster": "1"}, follow_redirects=False)
    assert started == ["start"]


def test_the_experiments_say_how_long_all_take(client):
    assert " in all</span>" in client.get("/experiments").text


def test_a_result_to_measure_again_opens_at_once_and_shows_how_far(client, monkeypatch):
    # After a new version of the metrics many runs are measured again: the page waits in the background, not the reader.

    started = []
    monkeypatch.setattr(analysis, "to_measure", lambda d: 100)
    monkeypatch.setattr(analysis, "analyse_in_background", lambda d: (started.append(d.name), analysis.PROGRESS.setdefault(str(d.path), [40, 100])))
    try:
        page = client.get("/results/ifip-networking-2026").text
        assert "Analysing the runs" in page and "40 of 100 runs measured" in page and started == ["ifip-networking-2026"]
        assert "40 of 100" in client.get("/results/ifip-networking-2026/analysing").text
    finally:
        analysis.PROGRESS.clear()
    # Done: the waiting page reloads into the result.
    assert client.get("/results/ifip-networking-2026/analysing").headers.get("HX-Refresh") == "true"


def test_a_result_is_measured_in_a_process_of_its_own_and_not_again_after_it_failed(lab_files, monkeypatch):
    import threading

    from lab.results import Dataset

    dataset = Dataset.find("ifip-networking-2026")
    seen, ended = [], threading.Event()

    class Process:
        def __init__(self, args, **kw):
            assert args[-2:] == ["analyse", dataset.name]
            self.stdout = iter(["progress 1 2\n", "progress 2 2\n"])

        def wait(self):
            seen.append(list(analysis.PROGRESS[str(dataset.path)]))
            ended.set()
            return 1

    monkeypatch.setattr(analysis.subprocess, "Popen", Process)
    monkeypatch.setattr(analysis, "to_measure", lambda d: 2)
    monkeypatch.setattr(analysis, "_FAILED", {})
    assert analysis.analyse_in_background(dataset)
    assert ended.wait(5)
    for _ in range(50):  # the thread ends just after
        if str(dataset.path) not in analysis.PROGRESS:
            break
        threading.Event().wait(0.02)
    assert seen == [[2, 2]]
    assert not analysis.analyse_in_background(dataset)  # failed as it is: the page measures and shows why


def test_a_primary_comparison_that_cannot_be_significant_is_refused(lab_files):
    import pytest as _pytest


    e = config.Experiment.load(config.path("behaviour-oscillation"))
    assert e.primary  # 10 runs reach it
    few = e.model_copy(update={"runs": 5})
    with _pytest.raises(ValueError, match="cannot be significant"):
        few.check_files()


def test_polled_parts_of_a_result_never_wait_for_its_analysis(client, monkeypatch):
    # New runs of a running result are measured in the background: a poll keeps what it shows meanwhile.

    started = []
    monkeypatch.setattr(analysis, "to_measure", lambda d: 1)
    monkeypatch.setattr(analysis, "analyse_in_background", lambda d: started.append(d.name) or True)
    monkeypatch.setattr(analysis, "summary", lambda d: (_ for _ in ()).throw(AssertionError("measured in the request")))
    for part in ("header", "runs", "table"):
        assert client.get(f"/results/ifip-networking-2026/partials/{part}").status_code == 204
    assert started == ["ifip-networking-2026"] * 3


def test_the_health_check_needs_no_login_and_no_state(app, monkeypatch):
    from fastapi.testclient import TestClient

    from lab.web import context

    monkeypatch.setattr(context, "overview", lambda: (_ for _ in ()).throw(AssertionError("the overview was computed")))
    answer = TestClient(app).get("/healthz", follow_redirects=False)
    assert answer.status_code == 200 and answer.text == "ok"


def test_the_dock_shows_unmeasured_runs_without_measuring_them(lab_files, monkeypatch):
    from lab import problems
    from lab.results import Dataset, RunKey
    from lab.web import context

    d = Dataset.all()[0]
    key = RunKey("t", "bgp", "s", 1)
    monkeypatch.setattr(context, "_LOOKS", {})  # looks of other tests at the same result
    monkeypatch.setattr(Dataset, "done_stamps", lambda self: {key: 1})
    monkeypatch.setattr(Dataset, "keys", lambda self: [key])  # the problems of the result: of this run
    monkeypatch.setattr(Dataset, "is_done", lambda self, k: True)
    monkeypatch.setattr(Dataset, "run", lambda self, k: {"status": "completed"})
    monkeypatch.setattr(analysis, "known_metrics", lambda dataset: {})
    monkeypatch.setattr(analysis, "run_summary", lambda dataset: (_ for _ in ()).throw(AssertionError("measured for the dock")))
    assert context.looks(d) == {key: "open"}  # done as far as known, and without a prediction not green
    # The simulator can play the run but gave no answer, as after an error: told apart, to predict again.
    monkeypatch.setattr(context, "_LOOKS", {})
    with monkeypatch.context() as m:
        m.setattr(problems, "cannot_play", lambda dataset, k: None)
        assert context.looks(d) == {key: "unanswered"}
    monkeypatch.setattr(context, "_LOOKS", {})
    # Measured, but without a rest value: neither done nor failed.
    monkeypatch.setattr(analysis, "known_metrics", lambda dataset: {str(key): {"oscillates": 0, "settle_s": None}})
    assert context.looks(d) == {key: "unmeasured"}
    # A final check that found no rest fails the run, as in the runs table.
    monkeypatch.setattr(context, "_LOOKS", {})
    monkeypatch.setattr(Dataset, "run", lambda self, k: {"status": "completed", "events": [{"name": "final", "held": {}, "stable": False}]})
    monkeypatch.setattr(analysis, "known_metrics", lambda dataset: {str(key): {"oscillates": 0, "settle_s": 4.0}})
    monkeypatch.setattr(problems, "prediction", lambda dataset, k: {"converged": 20, "settled": 20, "runs": 20})
    assert context.looks(d) == {key: "failed"}  # the simulator always rests: not predicted


def test_the_papers_files_are_neither_written_nor_deleted(client):
    # Not from the pages either: the experiment, its scenarios and its topologies stay as they are. A copy may be made.
    t = topology.load("bad-gadget")
    body = {"routers": t["routers"], "roles": t["roles"], "source": t["source"]}
    over = client.post("/topologies/save", json={**body, "name": "bad-gadget", "original": "bad-gadget"})
    assert over.status_code == 422 and "paper" in over.json()["problems"][0]
    steps = [{"announce": {"rate": 1, "for": 5}}]
    assert "paper" in client.post("/scenarios/save", json={"name": "fill-60", "original": "fill-60", "steps": steps}).json()["problems"][0]
    before = config.path("ifip-networking-2026").read_text()
    client.post("/experiments/ifip-networking-2026/delete")
    assert config.path("ifip-networking-2026").read_text() == before
    assert client.post("/topologies/save", json={**body, "name": "t-paper-copy", "original": "bad-gadget", "mode": "copy"}).status_code == 200


def test_every_series_has_its_chart_and_every_chart_its_series():
    assert set(common.SERIES) | set(common.QUALITY_SERIES) == set(analysis.SERIES)


def test_the_host_charts_show_a_window_and_keep_it(client, monkeypatch, tmp_path):
    import time as clock

    from lab import host as hostload
    from lab.web import common

    monkeypatch.setattr(hostload, "history_file", lambda: tmp_path / "host-history.jsonl")
    # Minutes of the last hour with a gap, as while the web server was down.
    now = clock.time()
    rows = [{"t": now - 60 * k, "busy": 0.5, "lab": 0.3, "others": 0.2, "memory_mb": 1000.0, "lab_mb": 400.0, "gpu": None}
            for k in range(1, 60) if not 20 <= k < 30]
    watch = type("Watch", (), {"state": {}, "history": hostload.deque(), "minutes": hostload.deque(rows, maxlen=hostload.MINUTES_KEPT)})()
    monkeypatch.setattr(hostload, "_watching", lambda: watch)
    h = hostload.series(window="1h")
    assert h["window"] == "1h" and len(h["busy"]) == 60 and None in h["busy"] and 0.5 in h["busy"]
    assert len(common.bands([0] * 60, h["busy"], 1)) == 2  # the gap splits the band
    answer = client.get("/partials/lab?host=24h")
    assert answer.status_code == 200 and answer.cookies.get("host_window") == "24h"
    assert hostload.series(window="nonsense")["window"] == "5m"


def test_a_minute_is_kept_as_the_mean_of_its_seconds(tmp_path, monkeypatch):
    from lab import host as hostload

    monkeypatch.setattr(hostload, "history_file", lambda: tmp_path / "host-history.jsonl")
    seconds = [{"busy": 0.2, "lab": 0.1, "others": 0.1, "memory_mb": 100.0, "lab_mb": None, "gpus": []},
               {"busy": 0.4, "lab": 0.3, "others": 0.1, "memory_mb": 300.0, "lab_mb": None, "gpus": []}]
    minute = int(__import__("time").time() // 60) * 60
    row = hostload._minute(seconds, minute)
    assert row["t"] == minute and abs(row["busy"] - 0.3) < 1e-9 and row["memory_mb"] == 200.0 and row["lab_mb"] is None
    hostload._keep_minute(row)
    old = {**row, "t": 1}  # older than a week: dropped on load
    hostload._keep_minute(old)
    assert hostload._load_minutes() == [row]


def test_the_quality_tab_sets_simulator_and_lab_side_by_side(client, monkeypatch):
    from lab import simulate

    def agreement(dataset):
        cells = []
        for t, s in {(k.topology, k.scenario) for k in dataset.keys()}:
            cells.append({"topology": t, "scenario": s, "variant": "bgp", "mode": "bgp", "orders": 20, "orders_without_rest": 12,
                          "endless": 12, "measured": 6, "runs_without_rest": 5, "interval": [0.3588, 0.9958], "simulator": "sometimes",
                          "lab": "sometimes", "signal": None, "why_not": None})
            cells.append({"topology": t, "scenario": s, "variant": "obgp", "mode": "obgp-rp", "orders": 20, "orders_without_rest": 0,
                          "endless": 0, "measured": 6, "runs_without_rest": 2, "interval": [0.04, 0.78], "simulator": "never",
                          "lab": "sometimes", "signal": "the lab found no rest where the simulator always rested", "why_not": None})
        return {"cells": cells, "per_variant": {}}
    monkeypatch.setattr(simulate, "agreement", agreement)
    page = client.get("/results/ifip-networking-2026?tab=quality").text
    assert "Simulation and emulation" in page and "36–100 %" in page
    assert 'data-tip="the lab found no rest where the simulator always rested"' in page


def test_a_peak_shows_in_a_long_window(client, monkeypatch, tmp_path):
    import time as clock

    from lab import host as hostload
    from lab.web import common

    now = clock.time()
    # A quiet hour with one minute that held a second at 90 %: its mean is low, its peak is not.
    rows = [{"t": now - 60 * k, "busy": 0.1, "lab": 0.05, "others": 0.05, "memory_mb": 1000.0, "lab_mb": 400.0, "gpu": None,
             "busy_min": 0.05, "busy_max": 0.9 if k == 30 else 0.12, "memory_mb_min": 900.0, "memory_mb_max": 1100.0}
            for k in range(1, 60)]
    watch = type("Watch", (), {"state": {}, "history": hostload.deque(), "minutes": hostload.deque(rows), "this_minute": (0, [])})()
    monkeypatch.setattr(hostload, "_watching", lambda: watch)
    h = hostload.series(window="1h")
    assert max(v for v in h["busy"] if v is not None) == 0.9  # the chart shows the peak, not the minute's mean
    assert h["extremes"]["busy"] == (0.05, 0.9) and h["extremes"]["memory_mb"] == (900.0, 1100.0)
    machine = {"busy": 0.1, "lab": 0.05, "others": 0.05, "threads": 255, "total_mb": 1007 * 1024, "memory_mb": 1000.0, "lab_mb": 400.0, "gpus": []}
    monkeypatch.setitem(common.templates.env.globals, "host_series", lambda window="5m": h)
    html = common.templates.get_template("partials/lab.html").render(machine=machine, limits=None, max_routers=8, cluster_state={"status": "Running"})
    assert "max 90 %" in html and "the highest second of its span" in html


def test_the_list_keeps_a_verdict_until_its_result_changes(client, monkeypatch):
    from lab import analysis, results

    e = config.Experiment.load(config.path("lab-smoke"))
    d = results.Dataset.create(e, results.Dataset.new_name(e))
    (d.path / "status.json").write_text('{"state": "finished"}')
    made = []
    monkeypatch.setattr(analysis, "summary_if_known", lambda dataset: [])
    monkeypatch.setattr(result_pages, "verdict", lambda dataset: made.append(1) or {"passed": True, "reasons": [], "told": []})
    assert result_pages.known_verdict(d)["passed"] and result_pages.known_verdict(d)["passed"] and len(made) == 1
    d.update(predictions={})  # e.g. predict_again: judged anew
    result_pages.known_verdict(d)
    assert len(made) == 2
    assert result_pages.size_of(d) == results.folder_size(d.path)


def test_agents_read_the_agreement_without_the_cells_where_nothing_showed():
    from lab.web import agent

    quiet = {"orders": 20, "orders_with": 0, "runs": 6, "runs_with": 0, "signal": None}
    cell = lambda variant, without, **dev: {"variant": variant, "orders": 20, "orders_without_rest": without, "runs_without_rest": 0,
                                           "signal": None, "deviations": {"loop": quiet, **dev}}
    found = {"cells": [cell("a", 0), cell("b", 12), cell("c", 0, unreachable={**quiet, "orders_with": 15})], "per_variant": {"a": {}}}
    out = agent.short(found)
    assert [c["variant"] for c in out["cells"]] == ["b", "c"] and out["cells_left_out"] == 1
    assert out["cells"][0]["deviations"] == {} and list(out["cells"][1]["deviations"]) == ["unreachable"]
    assert out["per_variant"] == {"a": {}}


def test_while_a_search_runs_the_dock_offers_to_run_the_others_next(client, monkeypatch):
    from lab import simulation
    from lab.web import app as web

    monkeypatch.setattr(web.jobs, "active", lambda: None)
    monkeypatch.setattr(web.jobs, "queue", lambda: ["sim:1", "sim:2", "ifip-networking-2026"])
    monkeypatch.setattr(simulation, "running", lambda: {"id": "1", "routers": 5, "progress": 0.5})
    monkeypatch.setattr(simulation, "left_s", lambda s: 60)
    dock = client.get("/partials/dock").text
    assert 'aria-label="Run the simulator search next"' not in dock  # the waiting search is first already
    assert 'aria-label="Run ifip-networking-2026 next"' in dock
    assert "btn-danger" not in dock.split('id="dock-queue"')[1] and "btn-quiet-danger" in dock


def test_a_result_that_does_not_wait_cannot_run_next(client):
    r = client.post("/queue/next", data={"name": "nope"}, follow_redirects=False)
    assert r.status_code == 409 and "does not wait" in r.text


def test_router_colours_have_one_source():
    # --router-1 to --router-8 in styles.css, light and dark, read by the map of the Simulation and every graph.
    css = (config.ROOT / "lab/web/styles.css").read_text()
    for i in range(1, 9):
        assert len(re.findall(rf"--router-{i}: #[0-9a-f]{{6}};", css)) == 2
    for script in ("sim-map.js", "graph.js"):
        source = (config.ROOT / "lab/web/static" / script).read_text()
        assert "--router-" in source and "#0284c7" not in source


def test_a_copied_menu_is_enhanced_anew():
    # A variant added in the editor is a copy of the last row, its select marked enhanced and its button dead.
    # ui.js tells its own elements from copies, not by the mark, and removes the copied button.
    ui = (config.ROOT / "lab/web/static/ui.js").read_text()
    enhance = ui.split("function enhance(root)")[1].split("\n  }\n")[0]
    assert "data-custom" not in enhance and "done.has(e)" in enhance and "input[data-list]" in enhance
    assert 'nextElementSibling?.matches(".select-button")' in ui
    editor = (config.ROOT / "lab/web/templates/experiment.html").read_text()
    assert "cloneNode(true)" in editor and "dataset.custom" not in editor


def test_a_failed_result_says_failed_at_once_and_what_the_lab_does_meanwhile(client, monkeypatch):
    import json

    from lab import results
    from lab.web import app as web

    path = results.PRIVATE / "t-failed"
    path.mkdir(parents=True)
    e = Experiment.load(config.path("lab-smoke"))
    (path / "dataset.json").write_text(json.dumps({"experiment": e.model_dump(mode="json"), "commits": {v.name: "c0ffee" for v in e.variants},
                                                   "created": "2026-01-01", "versions": {}, "predictions": {}}))
    dataset = results.Dataset(path)
    dataset.write_status({"state": "failed", "error": "the Kubernetes API stopped answering", "phase": "removing the routers",
                          "total": 2, "done": 0, "current": None})
    monkeypatch.setattr(web.jobs, "queue", lambda: ["t-failed"])  # the runner still holds it while it cleans up
    header = client.get("/results/t-failed/partials/header", headers={"HX-Request": "true"}).text
    assert ">failed<" in header.replace(" ", "") or "failed" in header
    assert "queued" not in header and "The lab is removing the routers." in header


def test_a_result_the_simulator_answers_again_waits_in_the_queue_with_how_far(client, monkeypatch):
    import json

    from lab import results, simulate
    from lab.web import app as web

    path = results.PRIVATE / "t-again"
    path.mkdir(parents=True)
    e = Experiment.load(config.path("lab-smoke"))
    (path / "dataset.json").write_text(json.dumps({"experiment": e.model_dump(mode="json"), "commits": {v.name: "c0ffee" for v in e.variants},
                                                   "created": "2026-01-01", "versions": {}, "predictions": {}}))
    dataset = results.Dataset(path)
    dataset.write_status({"state": "finished", "total": 2, "done": 2, "current": None})
    assert "/results/t-again/predict-again" in client.get("/results/t-again/partials/header", headers={"HX-Request": "true"}).text
    # The button queues it first, through the queue as every job.
    asked, enqueue_again = [], web.jobs.enqueue_again
    monkeypatch.setattr(web.jobs, "enqueue_again", lambda name: asked.append(name) or simulate.again_changed(dataset, state="queued"))
    r = client.post("/results/t-again/predict-again", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/results/t-again" and asked == ["t-again"]
    page = client.get("/results/t-again").text
    assert "Asking the simulator again" in page and "Waits in the queue" in page and "predict-again/stop" in page and ">queued\n</span>" in page
    assert "The simulator answers it again, next in the queue" in client.get("/results").text
    simulate.again_changed(dataset, state="running", phase="every cell", done=3, total=12)
    assert "Every cell: 3 of 12 orders" in client.get("/results/t-again/analysing", headers={"HX-Request": "true"}).text
    # Answered: the page opens, judged anew, and tells what timed out.
    simulate.again_changed(dataset, state="answered", timed_out=["t|s"])
    assert client.get("/results/t-again/analysing", headers={"HX-Request": "true"}).headers.get("HX-Refresh") == "true"
    assert "did not end in time for t|s" in client.get("/results/t-again/partials/header", headers={"HX-Request": "true"}).text
    # Refused while it runs or waits.
    monkeypatch.setattr(web.jobs, "enqueue_again", enqueue_again)
    dataset.write_status({"state": "running", "total": 2, "done": 1, "current": None})
    r = client.post("/results/t-again/predict-again", follow_redirects=False)
    assert "error=" in r.headers["location"]


def test_the_previews_know_each_router_s_as_as_the_editor_does():
    # Without the AS, every router counted as one AS: BAD GADGET drew as a square, not a triangle round its origin.
    from lab.web.context import thumbnails
    t = {"roles": {"origins": ["a"]}, "routers": {"a": {"asn": 1, "neighbors": [{"name": "b"}]}, "b": {"asn": 2, "confederation": 7, "neighbors": [{"name": "a"}]}}}
    thumb = thumbnails({"t": t})["t"]
    assert thumb["routers"]["a"] == {"asn": 1, "neighbors": [{"name": "b"}]} and thumb["routers"]["b"]["confederation"] == 7


def test_a_speed_rule_saves_unchanged_through_the_builder():
    from starlette.datastructures import FormData

    e = Experiment.model_validate({"name": "speedy", "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "base", "mode": "obgp-rp", "ref": "abc"}, {"name": "new", "mode": "obgp-rp", "ref": "def"},
                                                {"name": "aa", "mode": "obgp-rp", "ref": "abc"}],
                                   "speed": {"baseline": "abc", "metric": "cpu_s_mean", "margin_pct": 4.5, "guards": ["settle_s", "flaps"], "guard_pct": 8}})
    v = experiment_pages.builder_values(e)
    form = [(k, str(v[k])) for k in ("name", "description", "runs", "seed", "cpus", "memory_mb", "memory_min_mb", "router_limit_mb", "hold_time",
                                      "keepalive", "connect_retry", "mrai", "refresh", "procs", "interval", "stable_s", "profile_s", "profile_routers", "record_routers")]
    form += [("topologies", t) for t in v["topologies"]] + [("scenarios", s) for s in v["scenarios"]] + [("paths", "on")]
    for i, x in enumerate(v["variants"]):
        form += [(f"v{i}_name", x["name"]), (f"v{i}_ref", x["ref"]), (f"v{i}_mode", x["mode"]), (f"v{i}_share", "50"), (f"v{i}_interval", ""), (f"v{i}_refresh_delay", "")]
    form += [(f"speed_{k}", ", ".join(x) if isinstance(x, list) else str(x)) for k, x in v["speed"].items()]
    assert experiment_pages.parse_builder(FormData(form)).speed == e.speed
    # Ticked one by one in the menu, as the editor sends them.
    ticked = [(k, x) for k, x in form if k != "speed_guards"] + [("speed_guards", "settle_s"), ("speed_guards", "flaps")]
    assert experiment_pages.parse_builder(FormData(ticked)).speed == e.speed


def test_a_result_leads_to_the_benchmark_area_only_where_it_measured_performance(client):
    page = client.get("/results/ifip-networking-2026?tab=runs").text
    assert ">Performance</a>" not in page and "Benchmark →" not in page  # no profiles, no speed rule
    unknown = client.get("/results/ifip-networking-2026?tab=performance").text  # a tab it does not have: the runs
    assert 'aria-current="page">Runs</a>' in unknown


def test_the_benchmark_area_shows_the_hotspots_of_a_variant_against_the_baseline_commit_of_its_mode(monkeypatch):
    from lab.web.routes import results as pages
    e = Experiment.model_validate({"name": "x", "runs": 10, "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "base", "mode": "obgp-rp", "ref": "a"}, {"name": "new", "mode": "obgp-rp", "ref": "b"},
                                                {"name": "aa", "mode": "obgp-rp", "ref": "a"}],
                                   "speed": {"baseline": "a", "margin_pct": 5}})
    cell = lambda cum: {"runs": 2, "left_out": 0, "windows": [], "seconds": sum(cum.values()), "buckets": {}, "allocated": {"f": 3.0},  # noqa: E731
                        "flat": dict(cum), "cum": dict(cum)}
    cells = {"base": cell({"github.com/osrg/gobgp/v4/pkg/server.filterpath": 2.0, "g": 1.0}),
             "new": cell({"github.com/osrg/gobgp/v4/pkg/server.filterpath": 1.0, "g": 0.5}), "aa": cell({"g": 1.0})}
    monkeypatch.setattr(analysis, "profile_cell", lambda d, t, s, v, run=0: cells[v])
    monkeypatch.setattr(analysis, "speed", lambda d: {"rule": {}, "level": 0.975, "cells": []})
    out = pages.performance(type("D", (), {"experiment": e, "keys": lambda self: []})(), "noble-eu", "fill-60", "")
    # The candidate first, against its baseline commit, the module path off the names.
    assert out["variant"] == "new" and out["against"] == "base"
    assert pages.performance(type("D", (), {"experiment": e, "keys": lambda self: []})(), "noble-eu", "fill-60", "aa")["against"] == "base"  # the A/A twin too
    assert out["hotspots"][0] == {"name": "github.com/osrg/gobgp/v4/pkg/server.filterpath", "short": "pkg/server.filterpath",
                                  "flat": 1.0, "cum": 1.0, "change": -1.0}
    assert out["changes"][0] == {"name": "github.com/osrg/gobgp/v4/pkg/server.filterpath", "short": "pkg/server.filterpath", "change": -1.0, "before": 2.0}
    assert pages.performance(type("D", (), {"experiment": e, "keys": lambda self: []})(), "noble-eu", "fill-60", "base")["against"] is None  # the baseline has none


def test_a_benchmark_is_set_up_in_one_form_and_saved_with_its_variants(client, lab_files):
    page = client.get("/experiments/new?benchmark=1").text
    assert 'name="bench_baseline"' in page and 'value="obgp-rp-pn"' in page
    from starlette.datastructures import FormData
    form = FormData([("name", "bench-x"), ("runs", "6"), ("seed", "1"), ("cpus", "8"), ("memory_mb", "16384"), ("hold_time", "9"), ("keepalive", "3"),
                     ("connect_retry", "5"), ("interval", "1"), ("stable_s", "5"), ("topologies", "noble-eu"), ("scenarios", "fill-60"),
                     ("v0_name", "ignored"), ("v0_ref", "HEAD"), ("v0_mode", "bgp"),
                     ("bench_baseline", "master"), ("bench_candidates", "fast"), ("bench_modes", "obgp-rp-pn"), ("bench_router", "busiest")])
    e = experiment_pages.parse_builder(form)
    assert [v.name for v in e.variants] == ["obgp-rp-pn", "obgp-rp-pn-aa", "obgp-rp-pn-new"]  # on the whole network, no feed
    assert e.benchmark.candidates == ["fast"] and e.speed.baseline == "master"
    # The router: a list of busiest and the routers with the most neighbors, checked against every topology on saving.
    assert 'name="bench_router"' in page and '<option value="busiest" selected>busiest</option>' in page and 'id="bench-routers"' in page
    offered = experiment_pages.builder_context()["bench_routers"]["noble-eu"]
    assert offered and offered[0][1] >= offered[-1][1]  # the most neighbors first
    e = experiment_pages.parse_builder(FormData([*[(k, v) for k, v in form.multi_items() if k != "bench_router"], ("bench_router", offered[0][0])]))
    assert e.benchmark.router == offered[0][0]
    with pytest.raises(ValueError, match="not in noble-eu"):
        experiment_pages.parse_builder(FormData([*[(k, v) for k, v in form.multi_items() if k != "bench_router"], ("bench_router", "as0")]))


def test_a_new_benchmark_starts_with_every_mode_ticked(client):
    page = client.get("/experiments/new?benchmark=1").text
    for mode in ("bgp", "bgp-pn", "obgp-rp-pn", "obgp-np", "obgp-paper"):
        assert f'name="bench_modes" value="{mode}" checked' in page
    assert 'value="obgp-paper-pn"' not in page and 'name="bench_feed"' in page


def test_a_result_whose_profiles_stop_before_rest_greys_its_benchmark_link(client, monkeypatch):
    from lab.results import Dataset
    from lab.web.routes import performance as area
    e = Dataset.find("ifip-networking-2026").experiment
    e = e.model_copy(update={"sampling": e.sampling.model_copy(update={"profile_s": 30.0})})
    monkeypatch.setattr(Dataset, "experiment", property(lambda self: e))
    monkeypatch.setattr(area, "kind_of", lambda d: None)
    page = client.get("/results/ifip-networking-2026?tab=runs").text
    assert 'href="/benchmark/ifip-networking-2026' not in page and "no CPU profile reached rest uncut" in page
    monkeypatch.setattr(area, "kind_of", lambda d: "profiled")
    assert 'href="/benchmark/ifip-networking-2026' in client.get("/results/ifip-networking-2026?tab=runs").text


def test_benchmarks_have_a_category_of_their_own(lab_files, monkeypatch):
    from lab.web import groups
    assert groups.of_experiment("benchmark-x") == "Benchmark"
    assert groups.of_experiment("performance-scale") == "Benchmark"
    monkeypatch.setattr(groups, "benchmark", lambda name: name == "my-speedup")
    assert groups.of_experiment("my-speedup") == "Benchmark" and groups.of_experiment("behaviour-mrai") == "Behaviour"


def test_the_benchmark_area_is_a_list_with_search_and_kinds_and_each_result_a_page_of_its_own(client):
    page = client.get("/benchmark").text
    assert 'href="/benchmark"' in page and "New benchmark" in page and 'data-filter="#benchmarks"' in page
    assert all(f'href="?show={k}"' in page for k in ("all", "benchmark", "profiled")) and "No benchmarks yet." in page
    assert "No profiled results yet." in client.get("/benchmark?show=profiled").text
    # The address of one before it had a page of its own leads there, what it chose kept.
    old = client.get("/benchmark?result=x-1&compare=bgp-new", follow_redirects=False)
    assert old.status_code == 301 and old.headers["location"] == "/benchmark/x-1?compare=bgp-new"
    assert client.get("/benchmark/ifip-networking-2026").status_code == 404  # neither a benchmark nor profiled


def test_the_benchmark_list_counts_its_verdicts_however_many_modes_it_has(client, monkeypatch):
    from lab.web.routes import performance as area
    e = Experiment.model_validate({"name": "b", "runs": 6, "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "benchmark": {"baseline": "6792c5c2", "candidates": ["b3dfb4b8"], "modes": ["bgp"]}})
    d = type("D", (), {"name": "b-1", "experiment": e, "status": {"state": "running"}, "meta": {}, "path": "b-1"})()
    monkeypatch.setattr(area.Dataset, "all", staticmethod(lambda: [d]))
    modes = {f"m{i}": "faster" for i in range(9)} | {"x": "no change shown", "y": "slower"}
    monkeypatch.setattr(area, "verdicts", lambda d: modes)
    page = client.get("/benchmark").text
    # One count per verdict, the most serious first, the modes in its tip: no mark per mode.
    assert page.index("1 slower") < page.index("1 no change shown") < page.index("9 faster")
    assert 'data-tip="m0, m1, m2, m3, m4, m5, m6, m7, m8"' in page and "rounded-sm" not in page.split("<tbody")[1]


def test_a_benchmark_has_a_page_of_its_own_with_its_pair_and_its_profiles_loaded_after(client, monkeypatch):
    from lab.web.routes import performance as area
    e = Experiment.model_validate({"name": "b", "runs": 6, "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "benchmark": {"baseline": "6792c5c2", "candidates": ["b3dfb4b8"], "modes": ["bgp"]}})
    d = type("D", (), {"name": "b-1", "experiment": e, "status": {"state": "finished"}, "meta": {}, "path": "b-1"})()
    monkeypatch.setattr(area.Dataset, "find", staticmethod(lambda name: d if name == "b-1" else None))
    monkeypatch.setattr(area, "measuring", lambda d: False)
    monkeypatch.setattr(analysis, "profiles_unread", lambda d: False)
    rule = {"baseline": "6792c5c2", "metric": "cpu_s_mean", "margin_pct": 5.0, "guards": ["settle_s"], "guard_pct": 10.0}
    monkeypatch.setattr(analysis, "speed", lambda d: {"rule": rule, "level": 0.9875, "cells": []})
    monkeypatch.setattr(analysis, "summary", lambda d: [{"topology": "noble-eu", "scenario": "fill-60", "variant": v,
                                                         "metrics": {"prof_s": {"median": s}}} for v, s in (("bgp", 10.0), ("bgp-new", 8.0))])
    monkeypatch.setattr(analysis, "paired", lambda *a: None)
    page = client.get("/benchmark/b-1?topology=noble-eu&scenario=fill-60").text
    assert "b3dfb4b8 against 6792c5c2" in page and 'href="/benchmark"' in page and "Where the CPU goes" in page
    assert 'hx-get="/benchmark/b-1/details?topology=noble-eu&amp;scenario=fill-60' in page and 'action="/benchmark/b-1"' in page
    # The link to its result leaves the page whole: swapped in, it found nothing to show.
    assert 'href="/results/b-1?topology=noble-eu&scenario=fill-60" hx-boost="false"' in page
    # While its metrics are computed, the page says how far.
    monkeypatch.setattr(area, "measuring", lambda d: True)
    monkeypatch.setitem(analysis.PROGRESS, "b-1", [3, 10])
    waiting = client.get("/benchmark/b-1").text  # the bar of a result's waiting page, polled the same way
    assert "3 of 10 runs measured" in waiting and 'hx-get="/results/b-1/analysing"' in waiting
    # Its profiles not read yet: read in the background, the page waits for them instead of its details.
    monkeypatch.setattr(area, "measuring", lambda d: False)
    monkeypatch.setattr(analysis, "profiles_unread", lambda d: True)
    monkeypatch.setattr(analysis, "analyse_in_background", lambda d: True)
    monkeypatch.setitem(analysis.PROGRESS, "b-1", [0, 0])
    waiting = client.get("/benchmark/b-1").text
    assert "Reading the profiles" in waiting and "/details?" not in waiting


def test_profiles_count_as_unread_until_their_cell_is_kept(tmp_path, monkeypatch):
    from lab.results import RunKey
    keys = [RunKey("t", "bgp", "s", i) for i in (1, 2)]
    runs = {1: {"status": "ok", "profiles": [{"complete": True}]}, 2: {"status": "ok", "profiles": [{"complete": False}]}}
    d = type("D", (), {"path": tmp_path, "keys": lambda self: keys, "is_done": lambda self, k: True, "run": lambda self, k: runs[k.index]})()
    monkeypatch.setattr(analysis, "PROFILE_CELLS", {})
    assert analysis.profiles_unread(d)
    analysis.keep(d, ["cell", "t", "s", "bgp", 0], [[1], analysis.VERSION], {"runs": 1})
    assert not analysis.profiles_unread(d)
    analysis.keep(d, ["cell", "t", "s", "bgp", 0], [[1], "old"], {"runs": 1})  # kept by metrics of another version
    assert analysis.profiles_unread(d)


def test_a_forest_plot_puts_every_mode_on_one_axis_with_its_margin():
    from lab.web.routes import performance as area
    cells = [{"baseline": "bgp", "variant": "bgp-new", "verdict": "faster", "baseline_median": 10.0, "shift": -1.0, "low": -1.5, "high": -0.5,
              "margin": 0.5, "aa": {"shift": 0.1}, "n": 9},
             {"baseline": "obgp-rp", "variant": "obgp-rp-new", "verdict": "too few runs", "n": 1}]
    plot = area.forest(cells)
    first, second = plot["rows"]
    assert (round(first["s"], 6), round(first["lo"], 6), round(first["hi"], 6), round(first["m"], 6), round(first["aa_s"], 6)) == (-10, -15, -5, 5, 1)
    assert second["drawn"] is False and plot["edge"] >= 15 and 0 in plot["ticks"]


def test_the_cores_a_profiled_router_used_come_from_its_samples_with_the_limit_of_its_threads(tmp_path):
    from lab.results import RunKey
    from lab.web.routes import performance as area
    e = Experiment.model_validate({"name": "x", "runs": 6, "topologies": ["noble-eu"], "scenarios": ["fill-60"], "bgp": {"procs": 2},
                                   "sampling": {"interval": 1.0}, "variants": [{"name": "a", "mode": "bgp"}]})
    key = RunKey("noble-eu", "a", "fill-60", 1)
    rows = [{"t": float(t), "router": "r1", "cpu_s": 1.5 * t, "metrics_age_s": 0} for t in range(10)] + [{"t": 1.0, "router": "r2", "cpu_s": 9.0}]
    run = {"events": [{"name": "announce", "t": 0.5}, {"name": "announced", "t": 5.0}], "profiles": [{"router": "r1", "end": 9.0}]}
    (tmp_path / key.path).mkdir(parents=True)
    (tmp_path / key.path / "run.json").write_text("{}")
    d = type("D", (), {"experiment": e, "path": tmp_path, "is_done": lambda self, k: k == key, "run": lambda self, k: run, "samples": lambda self, k: rows})()
    out = area.bottleneck(d, "noble-eu", "fill-60", ["a"])
    assert out["router"] == "r1" and out["limit"] == 2 and {round(c, 6) for _, c in out["lines"]["a"]} == {1.5}
    assert out["events"] == {"announce": 0.5, "announced": 5.0, "rest": 9.0}
    rows.clear()  # kept beside the result: read once
    assert area.bottleneck(d, "noble-eu", "fill-60", ["a"])["lines"] == out["lines"]


def test_the_call_tree_colours_a_change_only_beyond_what_the_aa_twin_shows():
    from lab.web.routes import performance as area
    node = lambda s, **c: {"s": s, "c": c}  # noqa: E731
    mine = {"tree_runs": 1, "tree": node(10.0, a=node(6.0, b=node(4.0)), g=node(4.0))}
    base = {"tree_runs": 1, "tree": node(10.0, a=node(5.0, b=node(3.0)), g=node(4.0))}
    aa = {"tree_runs": 1, "tree": node(10.0, a=node(6.0, b=node(3.1)), g=node(4.0))}
    boxes = {x["name"]: x for x in area.flame(mine, base, [], aa)["boxes"]}
    assert boxes["a"]["change"] == 0.0  # +1 s, as much as the A/A twin shows there: timing
    assert round(boxes["b"]["change"], 3) == 0.333 and boxes["g"]["change"] == 0.0  # +1 s beyond the A/A's +0.1 s
    zoomed = area.flame(mine, base, ["a"], aa)
    assert zoomed["boxes"][0]["root"] and zoomed["boxes"][0]["short"] == "a"  # the zoomed function as the bar across
    assert [x["name"] for x in zoomed["boxes"][1:]] == ["b"] and zoomed["total"] == 6.0


def test_a_new_benchmark_gets_a_name_no_experiment_has(lab_files, monkeypatch):
    from lab import config
    taken = set()
    monkeypatch.setattr(config, "path", lambda name: type("P", (), {"exists": lambda self: name in taken})())
    first = experiment_pages.free_benchmark_name()
    taken.add(first)
    assert first.startswith("benchmark-") and experiment_pages.free_benchmark_name() == f"{first}-2"


def test_the_overview_gives_every_mode_its_cpu_in_five_shares_and_what_a_candidate_changed(monkeypatch):
    from lab.web.routes import performance as area
    e = Experiment.model_validate({"name": "x", "runs": 6, "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "a", "mode": "bgp"}, {"name": "b", "mode": "obgp-rp"}]})
    med = lambda v: {"median": v}  # noqa: E731
    summary = [{"topology": "noble-eu", "scenario": "fill-60", "variant": "a",
                "metrics": {"prof_s": med(10.0), "prof_gc_s": med(3.0), "prof_export_s": med(4.0), "prof_policy_s": med(1.0), "prof_send_s": med(2.0)}},
               {"topology": "noble-eu", "scenario": "fill-60", "variant": "b", "metrics": {"prof_s": None}}]
    monkeypatch.setattr(analysis, "summary", lambda d: summary)
    out = area.overview(type("D", (), {"experiment": e, "keys": lambda self: []})(), "noble-eu", "fill-60", [])
    shares = {x["key"]: round(x["pct"]) for x in out["bars"][0]["shares"]}
    assert [b["variant"] for b in out["bars"]] == ["a"] and shares == {"routing": 50, "io": 20, "gc": 30, "api": 0, "other": 0}
    monkeypatch.setattr(analysis, "paired", lambda d, t, s, metric, v, b: {"n": 6, "change": -12.0, "shift_low": -2.0, "shift_high": -1.0}
                        if metric == "cpu_s_mean" else {"n": 6, "change": 1.0, "shift_low": -1.0, "shift_high": 2.0})
    rows = area.overview(type("D", (), {"experiment": e, "keys": lambda self: []})(), "noble-eu", "fill-60", [{"baseline": "a", "variant": "b"}])["changes"]
    # Without a rule nothing but the interval and the A/A twin decide. With one, a change within its margin stays plain.
    assert [(x["label"], x["change"], x["beyond"]) for x in rows[0]["cells"][:2]] == [("CPU", -12.0, True), ("Settle", 1.0, False)]


def test_the_overview_of_a_benchmark_shows_per_mode_the_baseline_commit_and_its_candidate(monkeypatch):
    from lab.web.routes import performance as area
    e = Experiment.model_validate({"name": "x", "runs": 6, "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "benchmark": {"baseline": "6792c5c2", "candidates": ["b3dfb4b8"], "modes": ["bgp"]}})
    med = lambda v: {"median": v}  # noqa: E731
    monkeypatch.setattr(analysis, "summary", lambda d: [{"topology": "noble-eu", "scenario": "fill-60", "variant": v, "metrics": {"prof_s": med(s)}}
                                                        for v, s in (("bgp", 10.0), ("bgp-new", 8.0))])
    monkeypatch.setattr(analysis, "paired", lambda d, t, s, metric, v, b: {"n": 6, "shift_pct": -20.0, "shift_low": -2.5, "shift_high": -1.5})
    out = area.overview(type("D", (), {"experiment": e, "keys": lambda self: []})(), "noble-eu", "fill-60", [{"baseline": "bgp", "variant": "bgp-new"}])
    (mode,) = out["modes"]
    assert out["pair"] and mode["mode"] == "bgp" and [(b["variant"], b["seconds"]) for b in mode["bars"]] == [
        ("bgp", 10.0), ("bgp-new", 8.0)]
    # The candidate with its change of the profiled CPU, beyond the interval and the margin, the baseline without.
    assert "change" not in mode["bars"][0] and (mode["bars"][1]["change"], mode["bars"][1]["beyond"]) == (-20.0, True)


def test_a_change_over_the_workload_counts_only_beyond_the_rules_margin(monkeypatch):
    from lab.web.routes import performance as area
    e = Experiment.model_validate({"name": "x", "runs": 6, "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "benchmark": {"baseline": "m", "candidates": ["c"], "modes": ["bgp"]}, "speed": {"baseline": "m", "margin_pct": 15}})
    monkeypatch.setattr(analysis, "summary", lambda d: [])
    monkeypatch.setattr(analysis, "paired", lambda d, t, s, metric, v, b: {"n": 6, "change": -12.0, "shift_low": -2.0, "shift_high": -1.0})
    rows = area.overview(type("D", (), {"experiment": e, "keys": lambda self: []})(), "noble-eu", "fill-60", [{"baseline": "bgp", "variant": "bgp-new"}])["changes"]
    assert rows[0]["cells"][0]["beyond"] is False  # −12 % with a margin of 15 %


def test_an_upload_to_zenodo_needs_its_target_typed(client, lab_files, monkeypatch):
    import json

    from lab import results, zenodo

    e = Experiment.load(config.path("lab-smoke"))
    path = results.PRIVATE / "t-up"
    path.mkdir(parents=True)
    (path / "dataset.json").write_text(json.dumps({"experiment": e.model_dump(mode="json"), "commits": {}, "created": "2026-01-01"}))
    (path / "manifest.json").write_text("{}")
    sent = []
    monkeypatch.setattr(zenodo, "draft", lambda tar, title, text, words, use: sent.append(use) or {"id": 1, "use": use, "url": "u"})
    post = lambda use, confirm: client.post("/results/t-up/zenodo", data={"use": use, "confirm": confirm}, follow_redirects=False).headers["location"]
    assert "did+not+match" in post("real", "upload to sandbox") and sent == []
    assert post("real", " Upload to Zenodo ") == "/results/t-up" and sent == ["real"]
    assert results.Dataset.find("t-up").zenodo["use"] == "real"
    answers = [{"submitted": False, "doi": None, "url": "u"}, {"submitted": True, "doi": "10.5072/zenodo.1", "url": "r"}]
    monkeypatch.setattr(zenodo, "status", lambda id, use: answers.pop(0))
    assert "not+published+it+yet" in client.post("/results/t-up/zenodo", follow_redirects=False).headers["location"]
    assert client.post("/results/t-up/zenodo", follow_redirects=False).headers["location"] == "/results/t-up"
    assert results.Dataset.find("t-up").zenodo["doi"] == "10.5072/zenodo.1"


def test_the_radar_puts_the_reference_on_its_circle_and_one_scale_on_every_axis():
    from lab.web.routes.performance import radar_radius, ring_label

    assert radar_radius(1.0, 0.5) == 0.5 and radar_radius(2 ** 0.5, 0.5) == 1.0 and radar_radius(2 ** -0.5, 0.5) == pytest.approx(0.0)
    assert radar_radius(8.0, 0.5) == 1.0  # beyond the rim it stays at the rim, marked hollow
    assert radar_radius(1.1, 1.0) - 0.5 == pytest.approx(0.5 - radar_radius(1 / 1.1, 1.0))  # less and more alike
    assert [ring_label(x) for x in (2 ** -0.25, 2 ** 0.25, 0.5, 2.0, 4.0)] == ["−16 %", "+19 %", "½×", "2×", "4×"]


def test_the_pair_is_any_two_variants_by_default_the_baseline_and_candidate_of_a_mode(monkeypatch):
    from lab import analysis
    from lab.web.routes import performance as P

    variants = [type("V", (), {"name": n, "records": False})() for n in ("bgp", "obgp-rp", "obgp-rp-aa", "obgp-rp-new")]
    e = type("E", (), {"topologies": ["t"], "cases_of": lambda self, t: ["s"], "speed": None, "variants": variants})()
    d = type("D", (), {"experiment": e, "keys": lambda self: []})()
    monkeypatch.setattr(analysis, "summary", lambda d: [{"topology": "t", "scenario": "s", "variant": "obgp-rp", "metrics": {"prof_s": {"median": 9.0}}}])
    monkeypatch.setattr(P, "twins_of", lambda e: {"obgp-rp-new": ("obgp-rp", "obgp-rp-aa"), "obgp-rp-aa": ("obgp-rp", None)})
    c = P.chosen(d, "", "", "", "", "")
    assert (c["reference"], c["compare"], c["aa"]) == ("bgp", "obgp-rp", None)  # without a rule: bgp and the busiest
    c = P.chosen(d, "t", "s", "", "obgp-rp", "obgp-rp-new")
    assert (c["reference"], c["compare"], c["aa"]) == ("obgp-rp", "obgp-rp-new", "obgp-rp-aa")  # the band only against its baseline
    assert P.chosen(d, "t", "s", "", "obgp-rp", "obgp-rp")["compare"] != "obgp-rp"
    e.speed = True
    monkeypatch.setattr(analysis, "speed", lambda d: {"cells": [{"topology": "t", "scenario": "s", "baseline": "obgp-rp", "variant": "obgp-rp-new"}]})
    c = P.chosen(d, "t", "s", "obgp-rp", "", "")  # a former link with mode
    assert (c["reference"], c["compare"]) == ("obgp-rp", "obgp-rp-new")


def test_a_new_benchmark_starts_from_the_workload_of_performance_scale_against_the_lab_commit(client, lab_files, monkeypatch):
    from lab import update
    monkeypatch.setattr(update, "git", lambda *a, **k: "abcd1234")
    page = client.get("/experiments/new?benchmark=1").text
    assert 'name="bench_baseline" list="refs" value="abcd1234"' in page and 'placeholder="branch or commit"' in page
    assert 'name="topologies" value="core-128" checked' in page and 'value="real-fill-20" checked' in page
    from starlette.datastructures import FormData
    form = FormData([("name", "bench-y"), ("runs", "9"), ("seed", "1"), ("cpus", "8"), ("memory_mb", "16384"), ("hold_time", "9"), ("keepalive", "3"),
                     ("connect_retry", "5"), ("interval", "1"), ("stable_s", "5"), ("topologies", "noble-eu"), ("scenarios", "fill-60"),
                     ("bench_baseline", "abcd1234"), ("bench_candidates", "fast"), ("bench_modes", "bgp"), ("bench_router", "busiest")])
    assert experiment_pages.parse_builder(form).description == "fast against abcd1234 on noble-eu, every mode."


def test_signing_out_revokes_the_session_also_where_its_cookie_was_copied(client):
    from fastapi.testclient import TestClient

    from lab.web import auth

    copy = TestClient(client.app)
    copy.cookies.set(auth.COOKIE, client.cookies.get(auth.COOKIE))
    assert copy.get("/settings", follow_redirects=False).status_code == 200
    client.post("/logout")
    assert copy.get("/settings", follow_redirects=False).headers["location"].startswith("/login")


def test_a_form_returns_only_to_a_page_of_the_lab():
    from types import SimpleNamespace

    from lab.web.common import back

    def posted_from(referer):
        return back(SimpleNamespace(headers={"referer": referer}), "/results")

    assert posted_from("http://testserver/results/x?tab=runs") == "/results/x?tab=runs"
    assert posted_from("http://testserver//evil.example/x") == "/results"
    assert posted_from("http://testserver/\\evil.example") == "/results"
    assert posted_from("") == "/results"
