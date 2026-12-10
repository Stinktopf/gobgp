import re
import time
from datetime import UTC

import pytest

from lab import config, results
from lab.config import Experiment
from lab.web import tokens

MCP = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


def bearer(token):
    return {"authorization": f"Bearer {token}"}


TARGET = "c0ffee" * 6 + "abcd"  # the commit on GitHub an update goes to


@pytest.fixture(autouse=True)
def no_github(monkeypatch):
    """No fetch from GitHub in the tests: the branch there is at TARGET."""
    from lab import update

    monkeypatch.setattr(update, "target", lambda branch="": TARGET)
    tokens.caller.set(None)  # no token of an earlier test acts here


def test_a_token_is_shown_once_kept_as_hash_and_can_expire_or_be_revoked(lab_files):
    token, record = tokens.create("claude", "read", 30)
    assert token.startswith("obgp_") and token not in tokens.file().read_text()
    assert tokens.check(f"Bearer {token}")["id"] == record["id"] and tokens.check(f"Bearer {token}x") is None
    assert tokens.check(token) is None and tokens.check(None) is None
    stored = tokens.load()
    stored[0]["expires"] = int(time.time()) - 1
    tokens._save(stored)
    assert tokens.check(f"Bearer {token}") is None
    tokens.revoke(record["id"])
    assert tokens.load() == []
    with pytest.raises(ValueError):
        tokens.create("", "read", 30)
    with pytest.raises(ValueError):
        tokens.create("x", "admin", 30)


def test_the_api_reads_with_a_token_and_controls_only_with_scope_control(app, lab_files):
    from fastapi.testclient import TestClient

    results.Dataset.create(Experiment.load(config.path("lab-smoke")), "t-agent")
    reader, _ = tokens.create("reader", "read", 0)
    controller, _ = tokens.create("controller", "control", 0)
    c = TestClient(app)
    assert c.get("/api/v1/results").status_code == 401
    listed = c.get("/api/v1/results", headers=bearer(reader)).json()
    assert "t-agent" in [r["name"] for r in listed]
    assert c.get("/api/v1/results/t-agent", headers=bearer(reader)).json()["problems"] == {"error": 0, "check": 0, "property": 0, "unmeasured": 0, "retried": 0, "note": 0}
    assert c.get("/api/v1/results/nothing", headers=bearer(reader)).status_code == 404
    assert c.get("/api/v1/results/t-agent/log?grep=(", headers=bearer(reader)).status_code == 422
    assert c.get(f"/api/v1/results/t-agent/log?grep={'a' * 201}", headers=bearer(reader)).status_code == 422
    assert c.post("/api/v1/queue/pause", headers=bearer(reader)).status_code == 403
    assert c.post("/api/v1/queue/pause", headers=bearer(controller)).json() == {"paused": True}
    assert c.get("/", headers=bearer(reader), follow_redirects=False).headers["location"] == "/login"  # pages need the login


def tools(client, token):
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    answer = client.post("/mcp", json=call, headers={**MCP, **bearer(token)})
    assert answer.status_code == 200, answer.text
    return {t["name"] for t in answer.json()["result"]["tools"]}


def test_mcp_offers_control_tools_only_to_a_control_token(app, lab_files):
    from fastapi.testclient import TestClient

    reader, _ = tokens.create("reader", "read", 0)
    controller, _ = tokens.create("controller", "control", 0)
    with TestClient(app) as c:
        assert c.post("/mcp", json={}, headers=MCP).status_code == 401
        read = tools(c, reader)
        assert {"status", "version", "results", "metrics", "summary", "runs", "paired", "agreement", "problems", "log"} <= read
        assert "start_experiment" not in read and "update_lab" not in read
        assert {"start_experiment", "stop_result", "pause_queue", "resume_queue", "update_lab"} <= tools(c, controller)
        call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "results", "arguments": {}}}
        answer = c.post("/mcp", json=call, headers={**MCP, **bearer(reader)}).json()
        assert not answer["result"].get("isError"), answer


def test_the_settings_make_a_token_show_it_once_and_revoke_it(client, lab_files):
    made = client.post("/settings/tokens", data={"name": "claude", "scope": "control", "days": "30"}, follow_redirects=False)
    page = client.get(made.headers["location"]).text
    token = page.split('id="new-token"', 1)[1].split(">", 1)[1].split("<", 1)[0]
    assert token.startswith("obgp_") and "claude mcp add --transport http obgp-lab" in page
    assert tokens.check(f"Bearer {token}")["scope"] == "control"
    assert token not in client.get(made.headers["location"]).text  # once only
    client.post(f"/settings/tokens/{tokens.load()[0]['id']}/revoke")
    assert tokens.check(f"Bearer {token}") is None


def test_the_certificate_is_public_with_its_fingerprint_in_the_settings(app, lab_files):
    import shutil
    import subprocess

    from fastapi.testclient import TestClient

    from lab.web.routes.settings import certificate_fingerprint

    c = TestClient(app)
    assert c.get("/certificate").status_code == 404  # no HTTPS, no certificate
    if not shutil.which("openssl"):
        pytest.skip("needs openssl")
    config.SETTINGS.mkdir(parents=True, exist_ok=True)
    cert = config.SETTINGS / "tls.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=test",
                    "-keyout", str(config.SETTINGS / "tls.key"), "-out", str(cert)], check=True, capture_output=True)
    assert c.get("/certificate").text == cert.read_text()
    printed = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", str(cert)], capture_output=True, text=True).stdout
    assert printed.strip().endswith(certificate_fingerprint())


def test_an_agent_updates_the_lab_only_while_nothing_runs_and_switches_after_a_rewrite(lab_files, monkeypatch):
    from types import SimpleNamespace

    from lab.web import agent

    done = []
    monkeypatch.setattr(agent.update, "restart_later", lambda lock: done.append("restart") or lock.close())
    monkeypatch.setattr(agent.update, "update", lambda expect=None: done.append("update") or "abc")
    monkeypatch.setattr(agent.update, "switch", lambda b, expect=None: done.append(f"switch {b}") or "def")
    monkeypatch.setattr(agent.jobs, "active", lambda: SimpleNamespace(name="r1"))
    with pytest.raises(ValueError, match="r1 runs"):
        agent.update_lab()
    monkeypatch.setattr(agent.jobs, "active", lambda: None)
    monkeypatch.setattr(agent.update, "status", lambda fetch: {"branch": "master", "resettable": False})
    assert agent.update_lab() == {"commit": "abc", "restarting": True}
    monkeypatch.setattr(agent.update, "status", lambda fetch: {"branch": "master", "resettable": True})
    agent.update_lab()
    assert done == ["update", "restart", "switch master", "restart"]


def test_an_update_keeps_the_cluster_claimed_until_the_server_starts_again(lab_files, monkeypatch):
    from lab.web import agent

    held = []
    monkeypatch.setattr(agent.jobs, "active", lambda: None)
    monkeypatch.setattr(agent.update, "restart_later", lambda lock: held.append((agent.cluster.holder(), lock)))
    assert agent.updating(lambda: "abc") == "abc"
    # The queue sees the cluster taken: no result starts on code the server does not have yet.
    (holder, lock), = held
    assert holder == "__maintenance__"
    lock.close()
    assert agent.cluster.holder() is None

    def broken():
        raise agent.update.UpdateError("local changes")
    with pytest.raises(agent.update.UpdateError):
        agent.updating(broken)
    assert agent.cluster.holder() is None  # a failed update leaves the cluster free


def test_an_update_waits_while_a_result_runs_and_cannot_be_approved_until_it_ends(client, monkeypatch):
    from types import SimpleNamespace

    from lab.web import agent, approvals

    _, entry = tokens.create("claude", "control", 0)
    tokens.caller.set(entry)
    waiting = agent.update_lab()["waiting"]
    monkeypatch.setattr(agent.jobs, "active", lambda: SimpleNamespace(name="r1"))
    assert approvals.waiting()[0]["blocked"] == "r1 runs. Pause the queue or wait until it ends, then update."
    assert agent.decide(waiting, True) == {"state": "waiting", "outcome": "r1 runs. Pause the queue or wait until it ends, then update."}
    assert approvals.get(waiting)["state"] == "waiting"  # not failed: it can still be approved once the result ends
    # The page with the result running as such a page shows it: the button is off, its reason in the tooltip.
    monkeypatch.setattr(agent.jobs, "active", lambda: None)
    monkeypatch.setitem(approvals.BLOCKS, "update_lab", lambda **_: "r1 runs. Pause the queue or wait until it ends, then update.")
    page = client.get("/settings").text
    assert 'data-tip="r1 runs. Pause the queue or wait until it ends, then update."' in page and f"/settings/actions/{waiting}/approve" not in page
    monkeypatch.setitem(approvals.BLOCKS, "update_lab", agent.update_blocked)
    assert approvals.waiting()[0]["blocked"] == ""
    # Nor while the cluster starts or stops, e.g. idle: the update waits for that too, it does not fail.
    with agent.cluster.claim("__maintenance__"):
        assert approvals.waiting()[0]["blocked"] == "The cluster starts or stops. Wait until it is done, then update."
        assert agent.decide(waiting, True)["state"] == "waiting"
    assert approvals.get(waiting)["state"] == "waiting"


def test_what_an_agent_does_is_logged_with_its_token_and_the_result_names_it(app, lab_files):
    from fastapi.testclient import TestClient

    controller, _ = tokens.create("claude", "control", 0)
    with TestClient(app) as c:
        started = c.post("/api/v1/experiments/lab-smoke/start", headers=bearer(controller)).json()["result"]
        call = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "pause_queue", "arguments": {}}}
        assert not c.post("/mcp", json=call, headers={**MCP, **bearer(controller)}).json()["result"].get("isError")
    assert results.Dataset.find(started).meta["started_by"] == "claude"
    assert [(a["token"], a["action"]) for a in tokens.activity()] == [("claude", "paused the queue"), ("claude", f"queued {started}")]


SMOKE = """description: A check of an agent
runs: 1
variants:
  - {name: bgp, mode: bgp}
topologies: [bad-gadget]
scenarios: [smoke-drain]
"""


def test_an_agent_writes_experiments_and_scenarios_but_never_the_papers(lab_files):
    from lab import scenario
    from lab.web import agent

    assert agent.save_experiment("agent-check", SMOKE) == {"saved": "agent-check", "runs": 1}
    assert config.path("agent-check").exists() and "bad-gadget" in agent.experiment_of("agent-check")["yaml"]
    with pytest.raises(ValueError, match="mode"):
        agent.save_experiment("agent-check", SMOKE.replace("mode: bgp", "mode: nonsense"))
    with pytest.raises(ValueError, match="mapping"):
        agent.save_experiment("agent-check", "- just a list")
    with pytest.raises(ValueError, match="paper"):
        agent.save_experiment("ifip-networking-2026", SMOKE)
    with pytest.raises(ValueError, match="paper"):
        agent.save_scenario("fill-60", agent.scenario_of("fill-30")["yaml"])
    with pytest.raises(ValueError, match="used by"):
        agent.delete_scenario("smoke-drain")
    assert agent.save_scenario("agent-steps", agent.scenario_of("smoke-drain")["yaml"]) == {"saved": "agent-steps"}
    assert scenario.path("agent-steps").exists()
    assert agent.delete_scenario("agent-steps") == {"deleted": "agent-steps"} and not scenario.path("agent-steps").exists()
    assert agent.delete_experiment("agent-check") == {"deleted": "agent-check"} and not config.path("agent-check").exists()
    assert "for" in agent.vocabulary()["steps"]["announce"] and "obgp-rp" in agent.vocabulary()["modes"]


def test_a_token_that_asks_first_waits_for_a_person_to_approve_or_reject(client, lab_files):
    from lab.web import agent, approvals

    asking, entry = tokens.create("careful", "control", 0, approval=True)
    tokens.caller.set(entry)
    waiting = agent.save_experiment("agent-check", SMOKE)
    assert waiting["action"] == "save the experiment agent-check" and not config.path("agent-check").exists()
    assert "careful" in client.get("/settings").text and "asks to save the experiment agent-check" in client.get("/settings").text
    client.post(f"/settings/actions/{waiting['waiting']}/approve")
    assert config.path("agent-check").exists() and agent.action(waiting["waiting"])["state"] == "done"
    rejected = agent.delete_experiment("agent-check")
    client.post(f"/settings/actions/{rejected['waiting']}/reject")
    assert config.path("agent-check").exists() and agent.action(rejected["waiting"])["state"] == "rejected"
    assert approvals.waiting() == []
    assert [a["action"] for a in tokens.activity(4)] == ["was refused: delete the experiment agent-check",
                                                        "asks to delete the experiment agent-check: a deletion cannot be undone",
                                                        "saved the experiment agent-check", "asks to save the experiment agent-check"]


def test_mcp_tells_an_agent_why_a_change_is_refused(app, lab_files):
    from fastapi.testclient import TestClient

    controller, _ = tokens.create("claude", "control", 0)
    call = {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "delete_experiment", "arguments": {"name": "ifip-networking-2026"}}}
    with TestClient(app) as c:
        answer = c.post("/mcp", json=call, headers={**MCP, **bearer(controller)}).json()["result"]
    assert answer["isError"] and "belongs to the paper's runs" in answer["content"][0]["text"]


def test_an_update_always_waits_and_no_agent_can_approve_itself(app, lab_files):
    from fastapi.testclient import TestClient

    from lab.web import agent, approvals

    direct, entry = tokens.create("claude", "control", 0)
    tokens.caller.set(entry)
    waiting = agent.update_lab()
    assert waiting["action"] == "update the lab" and approvals.get(waiting["waiting"])["state"] == "waiting"
    with TestClient(app) as c:
        assert "decide" not in tools(c, direct) and "approve" not in " ".join(tools(c, direct))
        refused = c.post(f"/settings/actions/{waiting['waiting']}/approve", headers=bearer(direct), follow_redirects=False)
    assert refused.headers["location"] == "/login" and approvals.get(waiting["waiting"])["state"] == "waiting"


def test_agents_may_fill_the_queue_only_up_to_their_budget(lab_files):
    from lab.web import agent, approvals

    _, entry = tokens.create("claude", "control", 0)
    tokens.caller.set(entry)
    tokens.save_limits(0)
    waiting = agent.start("lab-smoke")
    assert "longer than the 0 h agents may fill" in waiting["why"] and re.match(r"\d+ runs, about", approvals.get(waiting["waiting"])["details"])
    tokens.save_limits(720)
    assert agent.start("lab-smoke")["result"].startswith("lab-smoke-")


def test_resuming_a_result_counts_against_the_budget_too(lab_files):
    from lab.web import agent

    _, entry = tokens.create("claude", "control", 0)
    tokens.caller.set(entry)
    tokens.save_limits(720)
    result = agent.start("lab-smoke")["result"]
    agent.stop(result)
    tokens.save_limits(0)
    assert "longer than the 0 h agents may fill" in agent.resume(result)["why"]


def test_an_approval_fails_when_the_file_changed_since_the_agent_asked(client, lab_files):
    from lab.web import agent

    _, entry = tokens.create("careful", "control", 0, approval=True)
    tokens.caller.set(entry)
    waiting = agent.start("lab-smoke")
    config.path("lab-smoke").write_text(config.path("lab-smoke").read_text().replace("runs: 1", "runs: 6"))
    client.post(f"/settings/actions/{waiting['waiting']}/approve")
    outcome = agent.action(waiting["waiting"])
    assert outcome["state"] == "failed" and "changed" in outcome["outcome"]


def test_a_card_on_every_page_asks_and_its_answer_returns_to_that_page(client, lab_files):
    from lab.web import agent

    _, entry = tokens.create("careful", "control", 0, approval=True)
    tokens.caller.set(entry)
    waiting = agent.save_experiment("agent-check", SMOKE)
    dock = client.get("/partials/dock").text
    assert "careful</span> asks to save the experiment agent-check" in dock and f'data-asks="{waiting["waiting"]}"' in dock
    answer = client.post(f"/settings/actions/{waiting['waiting']}/approve", headers={"referer": "http://testserver/results"}, follow_redirects=False)
    assert answer.headers["location"] == "/results" and config.path("agent-check").exists()
    assert "data-asks" not in client.get("/partials/dock").text


def test_an_update_asked_for_before_the_lab_moved_on_closes_itself(lab_files, monkeypatch):
    from lab.web import agent, approvals

    _, entry = tokens.create("claude", "control", 0)
    tokens.caller.set(entry)
    monkeypatch.setattr(approvals, "head", lambda: "aaaa")
    waiting = agent.update_lab()
    assert [e["id"] for e in approvals.waiting()] == [waiting["waiting"]]
    monkeypatch.setattr(approvals, "head", lambda: "bbbb")  # updated by hand meanwhile
    assert approvals.waiting() == [] and agent.action(waiting["waiting"])["state"] == "obsolete"


def test_one_run_can_be_read_with_its_samples_and_loops(app, lab_files):
    from lab.web import agent

    d = results.Dataset.create(Experiment.load(config.path("lab-smoke")), "t-one")
    key = next(k for k in d.keys() if k.topology == "bad-gadget")
    routers = list(d.topology("bad-gadget")["routers"])
    a, b, o = routers[0], routers[1], routers[2]
    p = "10.0.0.0/24"
    samples = [{"t": 0.5, "router": o, "hops": f"* {p}=."}, {"t": 1.0, "router": a, "hops": f"* {p}={b}|"},
               {"t": 1.0, "router": b, "hops": f"* {p}={a}|", "hops_ms": 20}, {"t": 1.5, "router": b, "hops": f"{p}={o}|"}]
    d.write_run(key, {"status": "completed", "events": [{"name": "announce", "t": 0.0, "routers": [o]}], "host": {"cpu_mean": 0.1, "series": [[0, 1]]}}, samples)
    args = ("t-one", key.topology, key.variant, key.scenario, key.index)
    events = agent.run_events(*args)
    assert events["events"][0]["name"] == "announce" and "series" not in events["host"]
    rows = agent.run_samples(*args, routers=[b], limit=1)
    assert rows["rows"][0]["router"] == b and rows["more"] == 1
    loops = agent.run_forwarding(*args)["episodes"]
    assert any("loops" in e["problem"] and e["from_s"] == 1.02 and e["to_s"] == 1.5 for e in loops)
    # The same over HTTP, with a read token.
    from fastapi.testclient import TestClient

    reader, _ = tokens.create("reader", "read", 0)
    c = TestClient(app)
    base = f"/api/v1/results/t-one/runs/{key.topology}/{key.variant}/{key.scenario}/{key.index}"
    assert c.get(f"{base}/events", headers=bearer(reader)).json()["events"][0]["name"] == "announce"
    assert c.get(f"{base}/samples?routers={b}&limit=1", headers=bearer(reader)).json()["more"] == 1
    assert c.get(f"{base}/forwarding", headers=bearer(reader)).json()["episodes"]
    assert c.post("/api/v1/simulation/predict?topology=t&scenario=s", headers=bearer(reader)).status_code == 403


def test_an_agent_reads_where_the_profiled_routers_spent_their_cpu_against_a_baseline(tmp_path, monkeypatch):
    from test_analysis import _pprof

    from lab.results import RunKey
    from lab.web import agent
    keys = [RunKey("t", v, "s", i) for v in ("base", "new") for i in (1, 2)]
    for k in keys:
        (tmp_path / k.path).mkdir(parents=True)
        slow = 2 if k.variant == "base" else 1
        (tmp_path / k.path / "cpu-a-0.pb.gz").write_bytes(_pprof([(["f", "github.com/osrg/gobgp/v4/internal/pkg/table.UpdatePathAttrs"], slow * 10**9),
                                                                    (["runtime.gcBgMarkWorker"], 10**9)]))
    complete = {"status": "completed", "profiles": [{"router": "a", "chunks": [{"t": 0, "seconds": 5}], "end": 4, "complete": True}]}
    cut = {"status": "completed", "profiles": [{"router": "a", "chunks": [{"t": 0, "seconds": 5}], "end": 40, "complete": False}]}
    other = RunKey("t", "new", "s", 3)  # cut before rest: told, not counted
    (tmp_path / other.path).mkdir(parents=True)
    (tmp_path / other.path / "cpu-a-0.pb.gz").write_bytes(_pprof([(["runtime.gcBgMarkWorker"], 9 * 10**9)]))
    dataset = type("D", (), {"path": tmp_path, "keys": lambda self: [*keys, other], "is_done": lambda self, k: True,
                             "run": lambda self, k: cut if k == other else complete})()
    monkeypatch.setattr(agent, "_result", lambda name: dataset)
    out = agent.profile("r", "t", "s", "new", baseline="base")
    assert out["runs"] == 2 and out["left_out"] == 1 and out["seconds_per_run"] == 2 and out["buckets"]["export"] == 1 and out["buckets"]["gc"] == 1
    assert out["baseline"]["seconds_per_run"] == 3 and ["f", -1.0] in out["baseline"]["cum_change"][:2]
    assert agent.profile("r", "t", "s", "new", run=1)["runs"] == 1
    with pytest.raises(LookupError, match="no complete CPU profiles"):
        agent.profile("r", "t", "s", "other")


def test_the_list_of_results_never_waits_for_metrics_to_be_computed(lab_files, monkeypatch):
    # After a new version of the metrics nothing is known: the list says so instead of computing every result.
    from lab import analysis
    from lab.web import agent
    monkeypatch.setattr(analysis, "summary_if_known", lambda d: None)
    monkeypatch.setattr(agent, "verdict", lambda *a: pytest.fail("computed a verdict"))
    d = results.Dataset.create(Experiment.load(config.path("lab-smoke")), "t-agent")
    d.write_status({**d.status, "state": "finished"})
    listed = {r["name"]: r for r in agent.results()}
    assert listed["t-agent"]["verdict"] == {"passed": None, "reasons": ["its metrics are computed first: result tells it"]}


def test_an_agent_reads_the_totals_at_rest_of_every_run_beside_its_metrics(monkeypatch):
    from lab.results import RunKey
    from lab.web import agent

    run = {"status": "completed", "events": [{"name": "final", "t": 9, "stable": True,
                                              "shape": {"r1": [10, 30, 1, 2, 7], "r2": [10, 20, 3, 4, 3]}}]}
    fake = type("D", (), {"run": lambda self, k: run if k == RunKey("t", "v", "s", 1) else {"events": []}})()
    monkeypatch.setattr(agent, "_result", lambda name: fake)
    monkeypatch.setattr(agent.analysis, "run_summary", lambda d: {"t/v/s#1": {"cpu_s_mean": 1.5}, "t/v/s#2": {"cpu_s_mean": 1.6}})
    rows = agent.runs("x")
    assert rows[0]["totals"] == {"prefixes held": 20, "path length summed": 50, "from customers": 4, "from peers": 6, "from providers": 10}
    assert "totals" not in rows[1]  # a run without a final check at rest


def test_a_revoked_token_cannot_come_back_by_its_last_use(lab_files, monkeypatch):
    token, record = tokens.create("claude", "read", 0)
    before = tokens.load()
    tokens.revoke(record["id"])
    # A request read the tokens before the revocation: writing its last use loads them again, the token stays gone.
    real, calls = tokens.load, iter([before])
    monkeypatch.setattr(tokens, "load", lambda: next(calls, None) or real())
    assert tokens.check(f"Bearer {token}") is None
    assert real() == []


def test_an_approved_action_runs_once_and_only_while_its_token_is_valid(lab_files, monkeypatch):
    from lab.web import agent, approvals

    runs = []
    monkeypatch.setattr(agent.jobs, "pause", lambda: runs.append("pause"))
    _, entry = tokens.create("careful", "control", 0, approval=True)
    tokens.caller.set(entry)
    waiting = agent.pause()["waiting"]
    assert agent.decide(waiting, True)["state"] == "done"
    with pytest.raises(agent.NotFound):
        agent.decide(waiting, True)
    assert runs == ["pause"]
    # Revoked after it asked: the approval does not run it.
    waiting = agent.pause()["waiting"]
    tokens.revoke(entry["id"])
    assert agent.decide(waiting, True)["state"] == "failed" and runs == ["pause"]
    assert "revoked" in approvals.get(waiting)["outcome"]


def test_an_approved_update_goes_to_the_commit_shown_when_it_was_asked_for(lab_files, monkeypatch):
    from lab.web import agent, approvals

    asked = []
    monkeypatch.setattr(agent.jobs, "active", lambda: None)
    monkeypatch.setattr(agent.update, "status", lambda fetch: {"branch": "master", "resettable": False})
    monkeypatch.setattr(agent.update, "update", lambda expect=None: asked.append(expect) or "abc")
    monkeypatch.setattr(agent.update, "restart_later", lambda lock: lock.close())
    _, entry = tokens.create("claude", "control", 0)
    tokens.caller.set(entry)
    waiting = agent.update_lab(commit="0" * 40)["waiting"]  # an agent cannot choose the commit
    assert approvals.get(waiting)["args"]["commit"] == TARGET and TARGET[:12] in approvals.get(waiting)["details"]
    assert agent.decide(waiting, True)["state"] == "done" and asked == [TARGET]


def test_the_host_load_shows_the_minutes_asked_in_threads_with_the_limits(monkeypatch):
    from datetime import datetime

    from lab import cluster, host
    from lab.web import agent

    t0 = datetime(2026, 12, 8, 20, 30, tzinfo=UTC).timestamp()
    kept = [{"t": t0 + 60 * i, "busy": 0.5, "busy_max": 0.6, "lab": 0.25, "lab_max": 0.5, "lab_mb": 1000.4} for i in range(-1, 3)]

    monkeypatch.setattr(host, "_watching", lambda: type("Watch", (), {"minutes": kept})())
    monkeypatch.setattr(host, "now", lambda: {"threads": 256})
    monkeypatch.setattr(cluster, "capacity", lambda: {"cpus": 200, "memory_mb": 1})
    monkeypatch.setattr(cluster, "keep", lambda: (8, 0))
    monkeypatch.setattr(cluster, "free", lambda have=None: (192, 0))
    out = agent.host_load("2026-12-08T20:30", 2)
    assert {k: out[k] for k in ("threads", "budget", "keep", "for_lab")} == {"threads": 256, "budget": 200, "keep": 8, "for_lab": 192}
    assert [r["t"] for r in out["minutes"]] == ["2026-12-08T20:30", "2026-12-08T20:31"]
    assert out["minutes"][0] == {"t": "2026-12-08T20:30", "busy": 128.0, "busy_max": 153.6, "lab": 64.0, "lab_max": 128.0,
                                      "lab_mb": 1000, "lab_mb_max": None}
    with pytest.raises(ValueError, match="not a time"):
        agent.host_load("yesterday")
