import io
import json
import zipfile

import pytest

from lab import tla
from lab.results import queued

SPEC = {"MC.tla": "---- MODULE MC ----\n====\n", "cfg/a.cfg": "SPECIFICATION Spec\n", "cfg/b.cfg": "SPECIFICATION Spec\n"}

OK = """Model checking completed. No error has been found.
  Estimates of the probability that TLC did not check all reachable states
5689155 states generated, 1216068 distinct states found, 0 states left on queue.
The depth of the complete state graph search is 41.
"""
VIOLATED = """Error: Invariant ReachAtRest is violated.
Error: The behavior up to this point is:
122 states generated, 77 distinct states found, 41 states left on queue.
"""
CUT = """Progress(21) at 2026-10-28 16:51:34: 1,690,092 states generated (25,917 s/min), 451,436 distinct states found (6,273 ds/min), 105,170 states left on queue.
"""


def packed(names):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        for n in names:
            z.writestr(n, "x")
    return data.getvalue()


def test_tlc_output_gives_a_verdict():
    assert tla.parse(OK) == {"verdict": "ok", "states": 1216068, "depth": 41}
    failed = tla.parse(VIOLATED)
    assert failed["verdict"] == "failed" and "ReachAtRest is violated" in failed["error"] and failed["states"] == 77
    assert tla.parse(CUT, timed_out=True) == {"verdict": "time", "states": 451436, "depth": None}
    assert tla.parse("***Parse Error***\n")["verdict"] == "failed"
    assert tla.parse(CUT)["error"] == "TLC ended without a verdict"  # ended early without a timeout: never ok


def test_files_are_checked_before_a_check_is_kept(lab_files):
    assert tla.validate(SPEC, "MC", []) == ["cfg/a.cfg", "cfg/b.cfg"]
    for files, spec, configs, why in (({}, "MC", [], "needs files"), ({**SPEC, "../x.tla": ""}, "MC", [], "Names"),
                                      (SPEC, "Other", [], "Other.tla"), (SPEC, "MC", ["cfg/c.cfg"], "cfg/c.cfg"),
                                      ({"MC.tla": "x"}, "MC", [], "No configuration"),
                                      ({**SPEC, "big.tla": "x" * (tla.MAX_BYTES + 1)}, "MC", [], "larger")):
        with pytest.raises(ValueError, match=why):
            tla.validate(files, spec, configs)
    with pytest.raises(ValueError, match="Hours"):
        tla.start(SPEC, hours=0)
    assert tla.checks() == []


def test_a_check_waits_in_the_queue_runs_each_configuration_once_and_keeps_its_files_private(lab_files, monkeypatch):
    ran = []

    def one(entry, cfg, workers, heap):
        ran.append(cfg)
        return {"verdict": "ok" if cfg == "cfg/a.cfg" else "time", "states": 3, "depth": 2, "seconds": 0.1}
    monkeypatch.setattr(tla, "_run_one", one)
    monkeypatch.setattr(tla, "resources", lambda: (4, 2048))
    check_id = tla.start(SPEC, by="agent")
    assert tla.queue_name(check_id) in queued() and tla.check(check_id)["state"] == "queued"
    assert (tla.folder() / check_id / "spec" / "cfg" / "a.cfg").exists()
    assert str(tla.folder()).startswith(str(tla.config.SETTINGS))  # beside the settings, never under results
    done = tla.execute(check_id)
    assert done["state"] == "done" and ran == ["cfg/a.cfg", "cfg/b.cfg"] and tla.queue_name(check_id) not in queued()
    assert tla.summary(done) == {"holds": 1, "expected": 0, "unexpected": 0, "time": 1, "left": 0}
    assert done["workers"] == 4 and done["heap_mb"] == 2048


def test_a_paused_check_goes_on_with_the_configurations_left(lab_files, monkeypatch):
    ran = []
    monkeypatch.setattr(tla, "resources", lambda: (1, 2048))
    check_id = tla.start(SPEC)
    monkeypatch.setattr(tla, "_run_one", lambda e, cfg, w, h: ran.append(cfg) or {"verdict": "ok", "states": 1, "depth": 1, "seconds": 0})
    tla._change(check_id, lambda now: {"results": {"cfg/a.cfg": {"verdict": "ok"}}})
    tla.execute(check_id)
    assert ran == ["cfg/b.cfg"]


def test_a_stopped_check_leaves_the_queue_and_keeps_its_verdicts(lab_files):
    check_id = tla.start(SPEC)
    assert tla.stop(check_id)["state"] == "stopped" and tla.queue_name(check_id) not in queued()
    with pytest.raises(ValueError, match="does not run"):
        tla.stop(check_id)


def test_check_ids_are_digits_only(lab_files):
    for bad in ("../x", "", "1/2"):
        with pytest.raises(LookupError):
            tla.check(bad)


def test_tlc_runs_in_the_lab_share_with_the_spec_mounted(lab_files, monkeypatch):
    monkeypatch.setattr(tla.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(tla, "_image", lambda: None)
    monkeypatch.setattr(tla, "jar", lambda: tla.Path("/cache/tla2tools.jar"))
    import lab.simulate as simulate
    monkeypatch.setattr(simulate, "_lab_cpus", lambda n: ["--cpuset-cpus", "0-3", "--cpus", str(n)])
    check_id = tla.start(SPEC)
    args, name = tla.command(check_id, "cfg/a.cfg", "MC", 4, 4096)
    assert name == f"obgp-lab-tla-{check_id}" and "--label" in args and "obgp-lab" in args
    assert args[args.index("--memory") + 1] == "6144m" and "-Xmx4096m" in args and args[args.index("-workers") + 1] == "4"
    assert ["nice", "-n", "19"] == args[args.index("nice"):args.index("nice") + 3]
    assert args[args.index("--network") + 1] == "none" and f"{tla.folder() / check_id / 'meta'}:/meta" in args


def test_a_waiting_check_shows_in_the_dock_and_is_cancelled_there(client, lab_files):
    check_id = tla.start(SPEC)
    page = client.get("/partials/dock").text
    assert "Model check" in page and f'/queue/cancel?name=tla%3A{check_id}"' in page
    client.post("/queue/cancel", params={"name": f"tla:{check_id}"}, follow_redirects=False)
    assert tla.check(check_id)["state"] == "stopped" and tla.queue_name(check_id) not in queued()


def test_a_stopped_check_resumes_with_the_configurations_left_and_more_hours_for_those_out_of_time(lab_files):
    check_id = tla.start(SPEC)
    tla.stop(check_id)
    tla._change(check_id, lambda now: {"results": {"cfg/a.cfg": {"verdict": "time"}}})
    assert tla.resume(check_id)["left"] == 1  # a keeps its verdict
    tla.stop(check_id)
    out = tla.resume(check_id, hours=8)
    entry = tla.check(check_id)
    assert out["left"] == 2 and tla.queue_name(check_id) in queued()
    assert tla.hours_of(entry, "cfg/a.cfg") == 8 and tla.hours_of(entry, "cfg/b.cfg") == 4  # more hours only for those out of time
    with pytest.raises(ValueError, match="runs or waits"):
        tla.delete(check_id)
    tla.stop(check_id)
    assert tla.delete(check_id)["deleted"] and tla.checks() == []


def test_a_check_page_shows_verdicts_output_and_files(client, lab_files):
    check_id = tla.start(SPEC)
    tla.stop(check_id)
    tla._change(check_id, lambda now: {"results": {"cfg/a.cfg": {"verdict": "failed", "error": "Error: Invariant X is violated.", "states": 77, "depth": 3, "seconds": 2}}})
    out = tla.folder() / check_id / "out"
    out.mkdir()
    (out / "a.log").write_text("Error: Invariant X is violated.\nState 1: <Initial predicate>\nx = 0\n")
    page = client.get(f"/model-checks/{check_id}").text
    assert "unexpected" in page and "77" in page and "Resume" in page and "cfg/b.cfg" in page
    assert "The longest path from a start" in page and "every state in every order" in client.get("/model-checks").text
    assert "State 1" in client.get(f"/model-checks/{check_id}/log", params={"config": "cfg/a.cfg"}).text
    config = client.get(f"/model-checks/{check_id}/config", params={"name": "cfg/a.cfg"}).text
    assert "State 1" in config and "X is violated" in config and "breaks it" in config
    assert "MODULE MC" in client.get(f"/model-checks/{check_id}/file", params={"name": "MC.tla"}).text
    assert client.get(f"/model-checks/{check_id}/file", params={"name": "../x"}).status_code == 404
    assert f"/model-checks/{check_id}" in client.get("/simulation", params={"tab": "checks"}).text
    client.post(f"/model-checks/{check_id}/resume", data={"hours": "0"})
    assert tla.check(check_id)["state"] == "queued"


def test_every_check_is_named_by_its_networks_and_modes(client, lab_files):
    net = json.dumps({"routers": 2, "origin": 0, "links": [[0, 1]]})
    files = {"MC.tla": "---- MODULE MC ----\n====\n", "networks/gr5.json": net, "networks/line.json": net,
             "cfg/gr5-refresh-one-reach.cfg": "SPECIFICATION Spec\n\\* network: gr5\n", "cfg/gr5-hard-pn.cfg": "SPECIFICATION Spec\n\\* network: gr5\n",
             "cfg/case.cfg": "SPECIFICATION Spec\n\\* network: line\n\\* mode: obgp-sp\n"}
    plain = tla.start(files)
    assert tla.check(plain)["heading"] == "gr5 and line in 3 modes"
    one = tla.start(files, configs=["cfg/gr5-hard-pn.cfg", "cfg/gr5-refresh-one-reach.cfg"])
    assert tla.check(one)["heading"] == "gr5 in obgp-rp and obgp-hp-pn"
    # Names as gen.sh gives them without a line \\* network:, and configurations counted without either.
    named = tla.start({"MC.tla": files["MC.tla"], **{f"cfg/{t}-soft-one.cfg": "SPECIFICATION Spec\n" for t in ("a", "b", "c")}})
    assert tla.check(named)["heading"] == "3 networks in obgp-sp"
    assert tla.check(tla.start(SPEC))["heading"] == "2 configurations"
    assert tla.config_parts(plain, "cfg/gr5-refresh-one-reach.cfg") == ("gr5", "obgp-rp", "reach")
    assert tla.config_parts(plain, "cfg/case.cfg") == ("line", "obgp-sp", "")
    assert tla.config_parts(plain, "cfg/a.cfg") == ("", "", "a")
    assert tla.config_label(plain, "cfg/gr5-hard-pn.cfg") == "gr5, obgp-hp-pn"
    page = client.get(f"/model-checks/{plain}").text
    assert "<title>gr5 and line in 3 modes" in page and "TLC checks MC.tla" in page and ">obgp-rp</span> <span class=\"muted\">reach</span>" in page
    assert "gr5, obgp-rp, reach" in client.get(f"/model-checks/{plain}/config", params={"name": "cfg/gr5-refresh-one-reach.cfg"}).text
    assert "gr5 and line in 3 modes" in client.get("/model-checks").text and 'name="title"' not in client.get("/model-checks").text


def test_tlc_in_its_container_counts_as_the_lab(lab_files, monkeypatch):
    monkeypatch.setattr(tla.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(tla, "_image", lambda: None)
    monkeypatch.setattr(tla, "jar", lambda: tla.Path("/cache/tla2tools.jar"))
    import lab.simulate as simulate
    monkeypatch.setattr(simulate, "_lab_cpus", lambda n: [])
    args, _ = tla.command(tla.start(SPEC), "cfg/a.cfg", "MC", 1, 2048)
    assert f"{tla.host.MARK}=1" in args


def test_the_estimate_takes_times_of_the_same_topology_and_tlc_progress(lab_files, monkeypatch):
    files = {**SPEC, "cfg/t-none-one.cfg": "x", "cfg/t-none-pn.cfg": "x", "cfg/u-none-one.cfg": "x"}
    check_id = tla.start(files, configs=["cfg/t-none-one.cfg", "cfg/t-none-pn.cfg", "cfg/u-none-one.cfg"], hours=1)
    monkeypatch.setattr(tla.time, "time", lambda: 1000.0)
    tla._update(check_id, state="running", began="1970-01-01T00:15:00+00:00", current="cfg/t-none-pn.cfg", current_began=990.0,
                results={"cfg/t-none-one.cfg": {"verdict": "ok", "seconds": 30}})
    out = tla.folder() / check_id / "out"
    out.mkdir()
    (out / "t-none-pn.log").write_text(CUT)
    e = tla.estimate(tla._read(check_id))
    assert e["left_s"] == 20 and e["unknown"] == 1 and e["elapsed_s"] == 100
    assert e["states"] == 451436 and e["queue"] == 105170 and e["at_most_s"] == 3600 + 3590


def test_expected_violations_are_told_from_unexpected_ones():
    files = {"cfg/a.cfg": "SPECIFICATION Spec\n\\* expect: ReachAtRest violated\n", "cfg/b.cfg": "SPECIFICATION Spec\n"}
    expect = tla.expectations(files, ["cfg/a.cfg", "cfg/b.cfg"])
    assert expect == {"cfg/a.cfg": "ReachAtRest"}
    violated = {"verdict": "failed", "error": "Error: Invariant ReachAtRest is violated."}
    assert tla.outcome(violated, "ReachAtRest") == "expected" and tla.outcome(violated, None) == "unexpected"
    assert tla.outcome({"verdict": "failed", "error": "Error: Invariant Other is violated."}, "ReachAtRest") == "unexpected"
    assert tla.outcome({"verdict": "ok"}, "ReachAtRest") == "unexpected" and tla.outcome({"verdict": "ok"}, None) == "holds"
    assert tla.outcome({"verdict": "time"}, None) == "time" and tla.outcome(None, None) is None


def test_a_check_is_started_from_an_upload_of_a_zip_or_files(client, lab_files):
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in SPEC.items():
            z.writestr(f"tla/{name}", text)
        z.writestr("tla/notes.txt", "skipped")
    r = client.post("/model-checks", data={"spec": "MC", "hours": "2"}, files={"files": ("spec.zip", buf.getvalue())}, follow_redirects=False)
    check_id = r.headers["location"].rsplit("/", 1)[-1]
    entry = tla.check(check_id)
    assert entry["configs"] == ["cfg/a.cfg", "cfg/b.cfg"] and entry["hours"] == 2 and tla.queue_name(check_id) in queued()
    r = client.post("/model-checks", data={"spec": "MC", "hours": "1"}, files=[("files", ("MC.tla", SPEC["MC.tla"])), ("files", ("a.cfg", "x"))],
                    follow_redirects=False)
    assert tla.check(r.headers["location"].rsplit("/", 1)[-1])["configs"] == ["cfg/a.cfg"]
    r = client.post("/model-checks", data={"spec": "MC"}, files={"files": ("x.zip", b"not a zip")}, follow_redirects=False)
    assert "error=" in r.headers["location"]


def test_a_check_stopped_or_paused_meanwhile_records_no_verdict_and_its_worker_ends_cleanly(lab_files, monkeypatch):
    monkeypatch.setattr(tla, "resources", lambda: (1, 2048))
    check_id = tla.start(SPEC)

    def one(entry, cfg, workers, heap):
        tla.requeue(check_id)  # a pause while TLC runs
        return {"verdict": "failed", "error": "TLC ended without a verdict"}
    monkeypatch.setattr(tla, "_run_one", one)
    entry = tla.execute(check_id)
    assert entry["state"] == "queued" and entry["results"] == {} and tla.queue_name(check_id) in queued()
    from lab import cli
    monkeypatch.setattr(cli.notify, "check_ended", lambda e: None)
    monkeypatch.setattr(tla, "execute", lambda i: {**entry, "state": "queued"})
    assert cli.cmd_tla(type("A", (), {"action": "resume", "target": check_id})()) == 0  # not a failure of the worker


def test_tlc_that_ends_without_a_verdict_and_a_code_fails_the_check_and_runs_again_on_resume(lab_files, monkeypatch):
    monkeypatch.setattr(tla, "resources", lambda: (1, 2048))
    check_id = tla.start(SPEC)
    monkeypatch.setattr(tla, "command", lambda *a: (["sh", "-c", "exit 125"], None))
    entry = tla.execute(check_id)
    assert entry["state"] == "failed" and "code 125" in entry["error"] and entry["results"] == {}
    assert tla.resume(check_id)["left"] == 2


def test_names_and_zips_are_taken_with_care(lab_files):
    with pytest.raises(ValueError, match="Names"):
        tla.validate({**SPEC, "-h.tla": ""}, "MC", [])
    with pytest.raises(ValueError, match="same name"):
        tla.validate({**SPEC, "a.cfg": ""}, "MC", [])
    assert sorted(tla.from_zip(packed(["specA/MC.tla", "specA/cfg/a.cfg", "__MACOSX/specA/._MC.tla", "specA/._x.tla"]))) == ["MC.tla", "cfg/a.cfg"]
    assert sorted(tla.from_zip(packed(["specA/MC.tla", "specB/MC.tla"]))) == []  # two folders: nothing at the top
    assert sorted(tla.from_zip(packed(["MC.tla", "cfg/a.cfg", "docs/x.tla"]))) == ["MC.tla", "cfg/a.cfg"]


def test_a_counterexample_tells_a_loop_and_a_single_variable():
    text = "1: <Initial predicate>\nx = 0\n\n2: <Next line 3, col 1 to line 3, col 9 of module M>\nx = 1\n\n3: Back to state 1\n"
    assert [s["title"] for s in tla.trace(text)] == ["1: Initial predicate", "2: Next", "3: back to state 1"]
    assert tla.trace(text)[1]["vars"] == [("x", "1")]
    assert tla.outcome({"verdict": "failed", "error": "Temporal properties were violated."}, "Temporal") == "expected"


def test_a_check_runs_again_as_a_new_check_of_the_same_files(client, lab_files):
    check_id = tla.start({**SPEC, "cfg/b.cfg": "SPECIFICATION Spec\n\\* expect: Inv violated\n"}, hours=2)
    tla.stop(check_id)
    page = client.post(f"/model-checks/{check_id}/rerun", follow_redirects=False)
    new = page.headers["location"].rsplit("/", 1)[-1]
    entry = tla.check(new)
    assert new != check_id and entry["state"] == "queued" and entry["hours"] == 2 and entry["expect"] == {"cfg/b.cfg": "Inv"}
    assert tla.check(check_id)["state"] == "stopped" and tla.files(new) == tla.files(check_id)


def test_model_checks_have_a_page_of_their_own(client, lab_files):
    check_id = tla.start(SPEC)
    page = client.get("/model-checks").text
    assert f"/model-checks/{check_id}" in page and 'href="/model-checks" class="nav-link" aria-current="page" data-tip="Model checks with TLC">Model' in page
    assert client.get("/simulation?tab=checks", follow_redirects=False).headers["location"] == "/model-checks"


def test_a_configuration_reads_one_item_a_line_and_files_open_in_the_lab(client, lab_files):
    cfg = "SPECIFICATION Spec\nCONSTANTS Routers={1,2} Links<-x_Links\nINVARIANTS A B\n"
    assert tla.readable(cfg) == "SPECIFICATION Spec\nCONSTANTS\n  Routers={1,2}\n  Links<-x_Links\nINVARIANTS\n  A\n  B"
    check_id = tla.start({**SPEC, "cfg/a.cfg": cfg})
    page = client.get(f"/model-checks/{check_id}/config", params={"name": "cfg/a.cfg"}).text
    assert "  Links&lt;-x_Links" in page and 'data-folded="output,config"' in page
    assert "Download" in client.get(f"/model-checks/{check_id}/file", params={"name": "MC.tla"}).text
    assert client.get(f"/model-checks/{check_id}/file", params={"name": "MC.tla", "raw": 1}).text == SPEC["MC.tla"]


def test_a_request_without_a_field_gets_a_page_of_the_lab(client):
    page = client.post("/queue/cancel", headers={"accept": "text/html"}, follow_redirects=False)
    assert page.status_code == 422 and "<html" in page.text and "lacks or has a wrong name" in page.text
    assert client.post("/queue/cancel").json()["detail"][0]["loc"][-1] == "name"  # scripts keep the plain answer


GR5 = {"routers": 3, "origin": 0, "names": ["1", "2", "3"], "links": [[0, 1], [1, 2], [0, 2]], "customers": [[1, 0]], "peers": [[1, 2], [0, 2]],
       "events": [{"kind": "down", "from": 0, "to": 2, "after": -1}, {"kind": "withdraw", "after": 1 << 30}, {"kind": "announce", "after": 1 << 30},
                  {"kind": "up", "from": 0, "to": 2, "after": 1 << 30}]}


def test_a_configuration_names_its_network_and_the_lab_draws_it(client, lab_files):
    spec = {**SPEC, "cfg/a.cfg": "SPECIFICATION Spec\n\\* network: tri\n", "networks/tri.json": json.dumps(GR5)}
    view = tla.network_view(GR5)
    assert view["later"] == [["1", "3"]] and view["topology"]["roles"]["origins"] == ["1"]
    assert {m["name"]: m.get("relation") for m in view["topology"]["routers"]["2"]["neighbors"]} == {"1": "customer", "3": "peer"}
    assert view["facts"] == "3 routers, Gao-Rexford relations, origin 1, the origin withdraws and announces again, the dashed link 1 to 3 comes up later."
    for files, why in (({**SPEC, "cfg/a.cfg": "\\* network: gone\n"}, "networks/gone.json is not"),
                       ({**spec, "networks/tri.json": "{}"}, "no network the lab can draw: routers"),
                       ({**spec, "networks/tri.json": json.dumps({**GR5, "customers": [[1, 9]]})}, "customers"),
                       ({**spec, "networks/x y.json": "{}"}, "Names")):
        with pytest.raises(ValueError, match=why):
            tla.validate(files, "MC", [])
    check_id = tla.start(spec)
    tla.stop(check_id)
    assert tla.network(check_id, "cfg/a.cfg")["name"] == "tri" and tla.network(check_id, "cfg/b.cfg") is None
    page = client.get(f"/model-checks/{check_id}").text
    assert "tla-networks.js" in page and "data-network=" in page and "link 1 to 3 comes up later" in page
    config = client.get(f"/model-checks/{check_id}/config", params={"name": "cfg/a.cfg"}).text
    assert "data-network=" in config and "3 routers, Gao-Rexford relations" in config
    assert "tla-networks.js" not in client.get(f"/model-checks/{check_id}/config", params={"name": "cfg/b.cfg"}).text
    r = client.post("/model-checks", data={"spec": "MC", "hours": "1"}, follow_redirects=False,
                    files=[("files", ("MC.tla", SPEC["MC.tla"])), ("files", ("a.cfg", "SPECIFICATION Spec\n\\* network: tri\n")), ("files", ("tri.json", json.dumps(GR5)))])
    assert "networks/tri.json" in tla.files(r.headers["location"].rsplit("/", 1)[-1])
    assert sorted(tla.from_zip(packed(["MC.tla", "cfg/a.cfg", "networks/tri.json"]))) == ["MC.tla", "cfg/a.cfg", "networks/tri.json"]


TLA_IN = "---- MODULE MC ----\nEXTENDS OBGP\n${name}_Links == ${links}\n${name}_CP == ${customers}\n${name}_New == ${new}\n====\n"
CFG_IN = ('SPECIFICATION Spec\nCONSTANTS Routers=${routers} D=${origin} GR=${gr} PerNeighbor=${per_neighbor} Pruning="${pruning}" '
          "Flaps=${flaps} Links<-${name}_Links CP<-${name}_CP NewLink<-${name}_New\n")
FINDING = {"instance": {"family": "gao-rexford", "routers": 4, "origin": 0, "links": [[0, 1], [0, 2], [1, 2], [1, 3]],
                        "customers": [[1, 0], [2, 0], [3, 1]], "peers": [[1, 2]], "seed": 3},
           "finding": {"mode": "obgp-rp", "kind": "unreachable", "routers": [3], "detail": "BGP has a path, this mode none"},
           "results": {}, "count": 37, "of": 200, "in_model": False, "shown": {"obgp-rp/unreachable": 7}, "orders": 20}


def test_a_network_fills_the_templates_in_tla_notation_or_is_refused_with_the_reason():
    assert tla.model_network(FINDING["instance"]) == {
        "routers": "{1,2,3,4}", "origin": "1", "links": "{<<1,2>>,<<1,3>>,<<2,3>>,<<2,4>>}", "new": "{}",
        "customers": "{<<1,2>>,<<1,3>>,<<2,4>>}", "gr": "TRUE", "flaps": "0", "prefs": "{}"}
    q, b = 1 << 30, -1
    later = {"routers": 3, "origin": 0, "links": [[0, 1], [1, 2], [0, 2]], "events": [
        {"kind": "down", "from": 0, "to": 2, "after": b}, {"kind": "withdraw", "after": q}, {"kind": "announce", "after": q},
        {"kind": "up", "from": 0, "to": 2, "after": q}]}
    assert tla.model_network(later) == {"routers": "{1,2,3}", "origin": "1", "links": "{<<1,2>>,<<2,3>>}",
                                       "new": "{<<1,3>>}", "customers": "{}", "gr": "FALSE", "flaps": "2", "prefs": "{}"}
    # Local preference per session goes to BGP's module, link costs between ASes count for nothing.
    disagree = {"routers": 3, "origin": 2, "links": [[0, 1], [0, 2], [1, 2]], "costs": [1, 1, 1],
                "sessions": [{"from": 1, "to": 0, "local_pref": 200}, {"from": 0, "to": 1, "local_pref": 200}]}
    assert tla.model_network(disagree)["prefs"] == "{<<2,1,200>>,<<1,2,200>>}"
    for bad, why in [({**FINDING["instance"], "siblings": [[1, 2]]}, "no siblings"), ({**FINDING["instance"], "routers": 8}, "2 to 7"),
                     ({**later, "events": [{"kind": "down", "from": 0, "to": 1, "after": q}]}, "only a link down"),
                     ({**later, "events": [{"kind": "announce", "after": q}]}, "in turn"),
                     ({**disagree, "sessions": [{"from": 1, "to": 0, "deny_export": True}]}, "no sessions"),
                     ({**disagree, "as": [0, 0, 1]}, "no as, costs")]:
        with pytest.raises(ValueError, match=why):
            tla.model_network(bad)
    assert tla.model_modes(["obgp-rp", "bgp", "obgp-sp-pn"]) == ["bgp", "obgp-rp", "obgp-sp", "obgp-rp-pn", "obgp-sp-pn"]
    assert tla.model_modes(["bgp-pn", "obgp-so-pn"]) == [] and tla.model_modes(["bgp"]) == ["bgp"]


def test_a_finding_is_checked_in_every_order_with_the_templates_of_the_newest_check(client, lab_files, monkeypatch):
    from lab import simulate, simulation
    monkeypatch.setattr(simulate, "search", lambda *a, **k: [FINDING])
    search_id = simulation.run(4)["id"]
    case_id = simulation.cases(simulation.search(search_id))[0]["id"]
    with pytest.raises(ValueError, match="No model check brings"):
        tla.from_case(search_id, case_id)
    assert "Check in every order" in client.get(f"/simulation/{search_id}/{case_id}").text
    src = tla.start({"OBGP.tla": "---- MODULE OBGP ----\n====\n", "MC.tla": "---- MODULE MC ----\n====\n", "cfg/a.cfg": "SPECIFICATION Spec\n",
                     "network.tla.in": TLA_IN, "network.cfg.in": CFG_IN})
    check_id = tla.from_case(search_id, case_id, by="test")
    assert tla.from_case(search_id, case_id) == check_id  # one check per case
    entry = tla.check(check_id)
    assert entry["source"] == {"search": search_id, "case": case_id, "spec": src}
    name = f"case{case_id}"
    assert entry["configs"] == [f"cfg/{name}-obgp-rp-pn.cfg", f"cfg/{name}-obgp-rp.cfg"]
    assert f"{name}_CP == {{<<1,2>>,<<1,3>>,<<2,4>>}}" in tla.file_text(check_id, "MC.tla")
    cfg = tla.file_text(check_id, f"cfg/{name}-obgp-rp-pn.cfg")
    assert 'PerNeighbor=TRUE Pruning="refresh"' in cfg and cfg.endswith(f"\\* network: {name}\n\\* mode: obgp-rp-pn\n")
    assert tla.file_text(check_id, "OBGP.tla").startswith("---- MODULE OBGP")
    net = json.loads(tla.file_text(check_id, f"networks/{name}.json"))
    assert net["names"] == ["r0", "r1", "r2", "r3"] and net["numbers"] == [1, 2, 3, 4]
    page = client.get(f"/simulation/{search_id}/{case_id}").text
    assert "In every tool" in page and "Open the model check" in page and f"config?name=cfg/{name}-obgp-rp.cfg" in page
    assert f"/simulation/{search_id}/{case_id}" in client.get(f"/model-checks/{check_id}").text
    assert client.post(f"/simulation/{search_id}/{case_id}/model-check", follow_redirects=False).headers["location"] == f"/model-checks/{check_id}"


TRACE = """Error: Invariant ReachAtRest is violated.
Error: The behavior up to this point is:
State 1: <Initial predicate>
/\\ inbox = << <<<<>>, <<>>, <<>>>>,
   <<<<[p |-> <<1>>, t |-> "ann"]>>, <<>>, <<>>>>,
   <<<<>>, <<>>, <<>>>> >>

State 2: <Deliver line 1, col 1 to line 2, col 2 of module OBGP>
/\\ inbox = << <<<<>>, <<>>, <<>>>>,
   <<<<>>, <<>>, <<>>>>,
   <<<<>>, <<[p |-> <<2, 1>>, t |-> "ann"]>>, <<>>>> >>

State 3: <Deliver line 1, col 1 to line 2, col 2 of module OBGP>
/\\ inbox = << <<<<>>, <<>>, <<>>>>,
   <<<<>>, <<>>, <<>>>>,
   <<<<>>, <<>>, <<>>>> >>
"""


def test_a_counterexample_becomes_an_order_for_the_simulator_and_is_compared_message_by_message():
    assert tla.value('(2 :> {[adm |-> TRUE, path |-> <<1>>]}) ') == {2: [{"adm": True, "path": [1]}]}
    steps, model = tla.order(TRACE, "inbox", ["1", "2", "3"])
    assert steps == [{"kind": "deliver", "from": 0, "to": 1}, {"kind": "deliver", "from": 1, "to": 2}]
    assert [m["path"] for m in model] == [[0], [1, 0]]
    alike = {"steps": [{"kind": "update", "path": [65001]}, {"kind": "update", "path": [65002, 65001]}], "result": {}}
    assert tla.compare(model, alike) == {"agree": 2, "step": None, "steps": 2}
    other = {"steps": [{"kind": "update", "path": [65001]}, {"kind": "withdraw"}], "result": {}}
    c = tla.compare(model, other)
    assert c["agree"] == 1 and c["step"] == 1
    assert tla.verdict(c)["why"] == "After 1 alike, the model delivers an update via r1→r0 from r1 to r2, while the code delivers a withdrawal."
    short = {"steps": [{"kind": "update", "path": [65001]}], "result": {"diverged": {"step": 1, "reason": "nothing to deliver from 1 to 2"}}}
    assert tla.verdict(tla.compare(model, short))["why"].endswith("while the code has nothing to deliver from r1 to r2.")


def test_a_counterexample_plays_on_the_simulators_map(client, lab_files, monkeypatch):
    from lab import simulate
    cfg = "cfg/line.cfg"
    check_id = tla.start({"MC.tla": "---- MODULE MC ----\n====\n", "networks/line.json": json.dumps({"routers": 3, "origin": 0, "links": [[0, 1], [1, 2]], "names": ["1", "2", "3"]}),
                          cfg: "SPECIFICATION Spec\n\\* network: line\n\\* mode: obgp-rp\n\\* deliveries: inbox\n"})
    assert "data-trace=" not in client.get(f"/model-checks/{check_id}/config?name={cfg}").text  # no counterexample yet
    tla._update(check_id, results={cfg: {"verdict": "failed", "states": 3, "depth": 3, "seconds": 1, "error": "Error: Invariant ReachAtRest is violated."}})
    tla.out_path(check_id, cfg).parent.mkdir(parents=True, exist_ok=True)
    tla.out_path(check_id, cfg).write_text(TRACE)
    assert "data-trace=" in client.get(f"/model-checks/{check_id}/config?name={cfg}").text  # the player on the page
    got = {}
    monkeypatch.setattr(simulate, "trace", lambda inst, mode: got.update(inst=inst, mode=mode) or
                        {"steps": [{"kind": "update", "path": [65001]}, {"kind": "update", "path": [65002, 65001]}], "result": {"best": [[], [65001], [65002, 65001]]}})
    played = client.get(f"/model-checks/{check_id}/play/trace?name={cfg}").json()
    assert got["mode"] == "obgp-rp" and got["inst"]["order"][1] == {"kind": "deliver", "from": 1, "to": 2} and "names" not in got["inst"]
    assert played["verdict"]["agree"] and played["verdict"]["label"] == "Model and code agree"
    old = client.get(f"/model-checks/{check_id}/play?name={cfg}", follow_redirects=False)
    assert old.status_code == 303 and old.headers["location"] == f"/model-checks/{check_id}/config?name=cfg/line.cfg#play"
    seq = tla.sequence(check_id, cfg)
    assert seq["names"] == ["1", "2", "3"] and [x["label"] for x in seq["steps"]] == ["1", "2→1"]
    assert seq["end"] == "ReachAtRest is false here"
    assert "data-seq=" in client.get(f"/model-checks/{check_id}/config?name={cfg}").text
    # The network goes to the lab as an experiment of every mode, its events a scenario, the same one when asked again.
    answer = client.post(f"/model-checks/{check_id}/lab?name={cfg}", follow_redirects=False)
    made = tla.lab_name(check_id, "line")
    assert answer.status_code == 303 and answer.headers["location"] == f"/experiments/{made}"
    from lab import config as lab_config
    experiment = lab_config.Experiment.load(lab_config.path(made))
    assert experiment.topologies == [made] and "obgp-rp" in [v.name for v in experiment.variants] and f"/model-checks/{check_id}/config" in experiment.description
    assert tla.to_lab(check_id, cfg) == made and "Play in the lab" in client.get(f"/model-checks/{check_id}/config?name={cfg}").text
    # The lab's name leads back to the check and its network. Without a run or an order seen, the check's page has no tool columns.
    assert tla.from_lab(made) == (check_id, "line") and tla.from_lab("tla-zz-line") is None and tla.from_lab("sim-1-0") is None
    page = client.get(f"/model-checks/{check_id}").text
    assert ">Simulator</th>" not in page
    assert 'id="tools"' not in client.get(f"/model-checks/{check_id}/config?name={cfg}").text
    # Without a line \* deliveries: the diagram takes the variable that holds queues of messages.
    assert tla._deliveries("", TRACE.replace("/\\ inbox", "/\\ rib = << <<<<>>>> >>\n/\\ inbox", 1)) == "inbox" and tla._deliveries("\\* deliveries: q\n", TRACE) == "q"


def test_a_topology_is_checked_in_bgp_with_its_own_module_and_in_every_mode_of_obgp(client, lab_files, monkeypatch):
    from lab import simulate
    from lab import topology as topologies
    # The simulator's orders before the check: BGP does not converge in some, OBGP always does.
    monkeypatch.setattr(simulate, "run", lambda inst, seeds, per_neighbor=False, **k: {
        **({} if per_neighbor else {"bgp": {"runs": 20, "findings": {"no-convergence": 16, "transient-loop": 16}}}),
        **{m + ("-pn" if per_neighbor else ""): {"runs": 20, "findings": {}} for m in ("obgp-rp", "obgp-sp", "obgp-hp", "obgp-np")}})
    with pytest.raises(ValueError, match="No model check brings"):
        tla.from_topology("bad-gadget")
    bgp_in = "---- MODULE BGPMC ----\nEXTENDS BGP\n${name}_Links == ${links}\n${name}_Pref == ${prefs}\n====\n"
    bgp_cfg = ("SPECIFICATION Spec\nCONSTANTS Routers=${routers} D=${origin} Links<-${name}_Links Pref<-${name}_Pref\n\\* spec: BGPMC\n"
               "\\* shows: no-convergence Temporal\n")
    src = tla.start({"OBGP.tla": "---- MODULE OBGP ----\n====\n", "BGP.tla": "---- MODULE BGP ----\n====\n", "MC.tla": "---- MODULE MC ----\n====\n",
                     "cfg/a.cfg": "SPECIFICATION Spec\n", "network.tla.in": TLA_IN, "network.cfg.in": CFG_IN, "bgp.tla.in": bgp_in, "bgp.cfg.in": bgp_cfg})
    check_id = tla.from_topology("bad-gadget", by="test")
    assert tla.from_topology("bad-gadget") == check_id  # one check per topology
    entry = tla.check(check_id)
    assert {k: entry["source"][k] for k in ("topology", "spec")} == {"topology": "bad-gadget", "spec": src} and entry["heading"] == "BAD GADGET in 9 modes"
    assert entry["configs"][0] == "cfg/bad-gadget-bgp.cfg" and len(entry["configs"]) == 9
    bgp = tla.file_text(check_id, "cfg/bad-gadget-bgp.cfg")
    assert entry["expect"] == {"cfg/bad-gadget-bgp.cfg": "Temporal"}  # OBGP's templates map nothing here: it holds
    assert entry["source"]["simulator"]["bgp"] == {"orders": 20, "findings": {"no-convergence": 16, "transient-loop": 16}}
    assert "\\* mode: bgp" in bgp and tla.module_of(entry, "cfg/bad-gadget-bgp.cfg") == "BGPMC" and tla.module_of(entry, "cfg/bad-gadget-obgp-rp.cfg") == "MC"
    assert "<<3,1,200>>" in tla.file_text(check_id, "BGPMC.tla") and "BGP.tla" in tla.files(check_id)
    net = json.loads(tla.file_text(check_id, "networks/bad-gadget.json"))
    assert net["names"] == list(topologies.load("bad-gadget")["routers"]) and {"from": 2, "to": 0, "local_pref": 200} in net["sessions"]
    assert "bad_gadget_Links ==" in tla.file_text(check_id, "MC.tla") and "\\* network: bad-gadget" in bgp
    page = client.get(f"/model-checks/{check_id}").text
    assert "/topologies/bad-gadget" in page and ">bgp</span>" in page and "BAD GADGET" in page
    tla._update(check_id, state="done", results={"cfg/bad-gadget-bgp.cfg": {"verdict": "failed", "error": "Error: Temporal properties were violated."},
                                                 "cfg/bad-gadget-obgp-rp.cfg": {"verdict": "ok"}})
    assert tla.summary(tla.check(check_id))["expected"] == 1 and tla.summary(tla.check(check_id))["unexpected"] == 0
    config = client.get(f"/model-checks/{check_id}/config", params={"name": "cfg/bad-gadget-bgp.cfg"}).text
    assert "in 16 of 20 orders" in client.get(f"/model-checks/{check_id}").text and "BAD GADGET, bgp" in config and "The topology bad-gadget, 9 configurations" in client.get("/model-checks").text
    assert "Check in the model" in client.get("/topologies/bad-gadget").text and "Check in the model" not in client.get("/topologies/noble-eu").text
    with pytest.raises(ValueError, match="names the module X"):
        tla.start({"MC.tla": "---- MODULE MC ----\n====\n", "cfg/a.cfg": "SPECIFICATION Spec\n\\* spec: X\n"})
