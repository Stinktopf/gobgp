import re

from lab import config, notify
from lab.config import Experiment


class Posted:
    def __init__(self, status=204):
        self.calls, self.status = [], status

    def __call__(self, url, json, timeout):
        self.calls.append(json)
        return type("R", (), {"status_code": self.status, "raise_for_status": lambda r: None, "json": lambda r: {}})()


def result(state, **status):
    status = {"state": state, "done": 3, "total": 4, "began": "2026-09-30T10:00:00+00:00", "updated": "2026-09-30T11:05:00+00:00", **status}
    e = Experiment.load(config.path("lab-smoke"))
    return type("D", (), {"name": "r-1", "status": status, "experiment": e,
                          "meta": {"commits": dict.fromkeys((v.name for v in e.variants), "be5fb3fb4db6")}})()


def named(name, state, **status):
    d = result(state, **status)
    d.name = name
    return d


def test_problems_do_not_reveal_the_token(lab_files, monkeypatch):
    def fail(url, json, timeout):
        raise notify.requests.ConnectionError(f"cannot reach {url}")
    monkeypatch.setattr(notify.requests, "post", fail)
    problems = notify.test({"discord": "https://discord.com/api/webhooks/1/abc"})
    assert problems and "abc" not in problems[0]
    assert notify.masked("https://discord.com/api/webhooks/1/abc") == "https://discord.com/api/webhooks/1/…"
    notify.save({"discord": "https://discord.com/api/webhooks/1/abc"})
    assert notify.file().stat().st_mode & 0o777 == 0o600


def test_failed_checks_name_the_runs_and_the_first_problem(monkeypatch):
    from lab import analysis

    e = Experiment.load(config.path("lab-smoke"))
    failed = [{"topology": "t", "scenario": "smoke-all", "variant": e.variants[0].name, "run": r, "step": "21", "t": 1.0,
               "routers": ["fulda"], "problems": ["fulda holds 2 prefixes"]} for r in (1, 2)]
    from lab import problems

    monkeypatch.setattr(analysis, "failed_checks", lambda _: failed)
    monkeypatch.setattr(problems, "check_predicted", lambda d, key, step: False)
    assert notify._failed_checks(None, e) == f"`{e.variants[0].name}` 2 runs, fulda holds 2 prefixes"
    monkeypatch.setattr(problems, "check_predicted", lambda d, key, step: True if key.index == 1 else None)
    assert notify._failed_checks(None, e) == f"`{e.variants[0].name}` 1 run, fulda holds 2 prefixes"
    monkeypatch.setattr(problems, "check_predicted", lambda d, key, step: True)
    assert notify._failed_checks(None, e) is None
    monkeypatch.setattr(analysis, "failed_checks", lambda _: [])
    assert notify._failed_checks(None, e) is None


def test_a_host_at_its_limit_is_named_with_its_cause(monkeypatch):
    from lab import analysis

    where = {"topology": "noble-eu", "scenario": "fill-60", "variant": "bgp", "oscillating": True}
    limits = {"set": 10.0, "busy": [{**where, "cpu": 0.94}], "slow": [{**where, "hz": 2.63}]}
    monkeypatch.setattr(analysis, "integrity", lambda _: limits)
    assert notify._host_limit(None) == ("Up to 94 % of the CPUs in noble-eu, fill-60, `bgp`. "
                                        "Sampled down to 2.63 of 10 Hz in noble-eu, fill-60, `bgp`, times there exact to about 0.4 s. "
                                        "`bgp` oscillated there.")
    monkeypatch.setattr(analysis, "integrity", lambda _: {"set": 10.0, "busy": [], "slow": []})
    assert notify._host_limit(None) is None


def test_the_start_says_how_long_this_and_the_queue_take(lab_files, monkeypatch, caplog):
    from lab import estimate, results

    notify.save({"discord": "https://discord.com/api/webhooks/1/abc", "lab": "https://lab.example.org"})
    posted = Posted()
    monkeypatch.setattr(notify.requests, "post", posted)
    monkeypatch.setattr(estimate, "history", dict)
    monkeypatch.setattr(estimate, "remaining_s", lambda d, past: 3600.0)
    monkeypatch.setattr(results, "queued", lambda: ["r-1", "r-2"])
    monkeypatch.setattr(results.Dataset, "find", staticmethod(lambda name: result("queued")))
    notify.result_started(result("running", done=0, total=6))
    notify.result_started(result("running", done=2, total=6))
    notify.result_started(type("D", (), {"name": "r-1", "status": {}, "experiment": Experiment.load(config.path("lab-smoke"))})())
    started, resumed, new = (call["embeds"][0] for call in posted.calls)
    assert new["description"].startswith(f"{Experiment.load(config.path('lab-smoke')).runs_total()} runs, ")  # before the runner wrote its status
    assert started["title"] == "r-1 started" and started["url"] == "https://lab.example.org/results/r-1" and "fields" not in started
    first, queue = started["description"].splitlines()
    assert first.startswith("6 runs, about 1 h 00 min, until ") and queue.startswith("1 more queued, next r-2, all done around ")
    # Discord shows the date and the reader's own time: an end tomorrow is not read as today.
    assert re.search(r"until <t:\d+:f>$", first) and re.search(r"all done around <t:\d+:f>$", queue)
    assert resumed["title"] == "r-1 resumed" and resumed["description"].startswith("2 of 6 runs done, 4 to go")
    # A search of the simulator in the queue has no result: counted, not estimated, and no warning.
    monkeypatch.setattr(results, "queued", lambda: ["r-1", "sim:20261130083129902547"])
    monkeypatch.setattr(results.Dataset, "find", staticmethod(lambda name: None if name.startswith("sim:") else result("queued")))
    monkeypatch.setattr(estimate, "remaining_s", lambda d, past: d.name and 3600.0)
    with caplog.at_level("WARNING"):
        notify.result_started(type("D", (), {"name": "r-1", "status": {}, "experiment": Experiment.load(config.path("lab-smoke"))})())
    assert posted.calls[-1]["embeds"][0]["description"].splitlines()[1] == "1 more queued, next sim:20261130083129902547"
    assert "no estimate" not in caplog.text


def test_the_end_says_how_the_runs_ended_and_what_went_wrong(lab_files, monkeypatch):
    from lab import results

    notify.save({"discord": "https://discord.com/api/webhooks/1/abc"})
    posted = Posted()
    monkeypatch.setattr(notify.requests, "post", posted)
    monkeypatch.setattr(results, "queued", list)
    monkeypatch.setattr(notify, "_statuses", lambda d: "2 done, 1 did not come to rest")
    monkeypatch.setattr(notify, "_failed_checks", lambda d, e: None)
    monkeypatch.setattr(notify, "_host_limit", lambda d: None)
    monkeypatch.setattr(notify, "_properties", lambda d: None)
    monkeypatch.setattr(notify, "_verdict", lambda d: "Did not pass: 1 run not measured" if d.status["state"] == "finished" else None)
    notify.result_ended(result("running"))
    assert not posted.calls
    notify.result_ended(result("failed", error="the cluster is gone", errors=1))
    notify.result_ended(result("finished"))
    notify.result_ended(result("stopped"))
    failed, finished, stopped = (call["embeds"][0] for call in posted.calls)
    assert posted.calls[0]["content"] == "@here" and failed["description"].splitlines()[0] == "the cluster is gone"
    assert finished["description"] == "3 of 4 runs in 1 h 05 min\nDid not pass: 1 run not measured, 2 done, 1 did not come to rest" and "fields" not in finished
    assert posted.calls[1]["allowed_mentions"] == {"parse": []}
    assert "stopped by hand" in stopped["description"]



def test_unforeseen_broken_properties_and_the_end_of_a_search_are_told(lab_files, monkeypatch):
    from lab import problems, simulation

    found = [{"kind": "property", "cause": "loops", "predicted": False, "topology": "t", "variant": "v", "scenario": "s", "run": r} for r in (1, 2)]
    monkeypatch.setattr(problems, "broken", lambda d: found + [{**found[0], "cause": "reach", "predicted": True},
                                                               {**found[0], "cause": "holes", "predicted": None},  # not predictable
                                                               {**found[0], "kind": "unmeasured", "cause": "unmeasured"}])
    assert notify._properties(None) == "Loops at rest 2 runs"
    notify.save({"discord": "https://discord.com/api/webhooks/1/abc"})
    posted = Posted()
    monkeypatch.setattr(notify.requests, "post", posted)
    monkeypatch.setattr(simulation, "problems", lambda e: [{"proof": "contradicts it"}, {"proof": "outside its model"}])
    notify.search_ended({"id": "1", "state": "running"})
    notify.search_ended({"id": "1", "state": "done", "routers": 5})
    notify.search_ended({"id": "2", "state": "failed", "error": "the simulator timed out"})
    done, failed = (call["embeds"][0] for call in posted.calls)
    assert done["description"] == "2 problems on networks up to 5 routers, 1 contradicts the proof"
    assert failed["description"] == "the simulator timed out" and posted.calls[1]["content"] == "@here"


def test_without_a_webhook_nothing_is_estimated(lab_files, monkeypatch):
    from lab import estimate

    monkeypatch.setattr(estimate, "history", lambda: (_ for _ in ()).throw(AssertionError("estimated")))
    notify.result_started(result("running", done=0, total=6))
    notify.result_ended(result("finished"))
    notify.search_ended({"id": "1", "state": "done"})


def test_a_notification_neither_stops_a_result_nor_hides_how_it_ended(lab_files, monkeypatch, caplog):
    import pytest

    from lab import cli, cluster, results, runner

    d = results.Dataset.create(Experiment.load(config.path("lab-smoke")), "t-told")
    monkeypatch.setattr(cli.logging, "basicConfig", lambda **kw: None)
    monkeypatch.setattr(cli.signal, "signal", lambda *a: None)
    monkeypatch.setattr(notify, "result_started", lambda d: 1 / 0)
    monkeypatch.setattr(notify, "result_ended", lambda d: 1 / 0)
    ran = []
    monkeypatch.setattr(runner, "run", lambda d, stop: ran.append(d.name))
    assert cli._run(d) == 0 and ran == ["t-told"] and cluster.holder() is None
    assert caplog.text.count("no notification") == 2
    monkeypatch.setattr(runner, "run", lambda d, stop: (_ for _ in ()).throw(RuntimeError("the run broke")))
    with pytest.raises(RuntimeError, match="the run broke"):
        cli._run(d)
    assert cluster.holder() is None


def test_a_killed_web_server_is_told_apart(lab_files, monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "send", lambda embed, **kw: sent.append(embed["description"]))
    notify.lab_restarted(reboot=False, waiting=[], error="GET /login", killed=True)
    notify.lab_restarted(reboot=False, waiting=[], error="the web server ends, pid 7")
    assert "killed without a word" in sent[0] and sent[1].startswith("The web server had ended")


def test_the_end_tells_the_verdict(monkeypatch):
    from lab import problems

    monkeypatch.setattr(problems, "verdict", lambda d: {"passed": True, "reasons": []})
    assert notify._verdict(None) == "Passed"
    monkeypatch.setattr(problems, "verdict", lambda d: {"passed": False, "reasons": ["2 runs ended in an error", "1 run not measured"]})
    assert notify._verdict(None) == "Did not pass: 2 runs ended in an error, 1 run not measured"
    monkeypatch.setattr(problems, "verdict", lambda d: {"passed": None, "reasons": []})
    assert notify._verdict(None) is None


def test_the_run_counts_tell_runs_not_measured_apart(monkeypatch):
    from lab import analysis
    from lab.results import RunKey

    keys = [RunKey("t", "bgp", "s", i) for i in (1, 2, 3, 4)]
    runs = {keys[0]: "completed", keys[1]: "completed", keys[2]: "completed", keys[3]: "timeout"}
    d = type("D", (), {"statuses": lambda self: runs, "run": lambda self, k: {"events": []}})()
    monkeypatch.setattr(analysis, "run_summary", lambda d: {str(keys[0]): {"oscillates": 0, "settle_s": 1.0}, str(keys[1]): {"oscillates": 1}})
    assert notify._statuses(d) == "2 did not come to rest, 1 not measured"


def test_the_run_counts_tell_predicted_failed_checks_apart(monkeypatch):
    from lab import analysis, problems
    from lab.results import RunKey

    keys = [RunKey("t", "bgp", "s", i) for i in (1, 2, 3)]
    d = type("D", (), {"statuses": lambda self: dict.fromkeys(keys, "failed"), "run": lambda self, k: {"events": []}})()
    monkeypatch.setattr(analysis, "failed_checks", lambda d: [{"topology": "t", "variant": "bgp", "scenario": "s", "run": i, "key": "6.0#0"} for i in (1, 2, 3)])
    monkeypatch.setattr(problems, "check_predicted", lambda d, key, step: key.index != 3)
    assert notify._statuses(d) == "2 failed a check as predicted, 1 failed a check"


def test_a_broken_connection_says_the_notification_may_have_arrived(monkeypatch):
    import requests

    from lab import notify

    def refused(*a, **k):
        raise requests.ConnectionError("HTTPSConnectionPool: Max retries exceeded (Caused by NewConnectionError: Failed to establish a new connection)")

    def broken(*a, **k):
        raise requests.ConnectionError("('Connection aborted.', RemoteDisconnected('Remote end closed connection without response'))")

    monkeypatch.setattr(requests, "post", refused)
    assert notify.send({"title": "t"}, settings={"discord": "https://example.invalid/x"}) == ["Discord not reachable (ConnectionError)"]
    monkeypatch.setattr(requests, "post", broken)
    assert notify.send({"title": "t"}, settings={"discord": "https://example.invalid/x"}) == [
        "Discord did not answer (ConnectionError), the notification may have arrived"]


def test_an_end_names_the_next_result_whose_start_stays_quiet(lab_files, monkeypatch):
    from lab import estimate, results

    notify.save({"discord": "https://discord.com/api/webhooks/1/abc"})
    posted = Posted()
    monkeypatch.setattr(notify.requests, "post", posted)
    monkeypatch.setattr(estimate, "history", dict)
    monkeypatch.setattr(estimate, "remaining_s", lambda d, past: 3600.0)
    monkeypatch.setattr(results, "queued", lambda: ["r-1", "r-2", "r-3"])
    monkeypatch.setattr(results.Dataset, "find", staticmethod(lambda name: named(name, "queued", total=6)))
    for name in ("_statuses", "_verdict", "_host_limit", "_properties"):
        monkeypatch.setattr(notify, name, lambda d: None)
    monkeypatch.setattr(notify, "_failed_checks", lambda d, e: None)
    notify.result_ended(result("finished"))
    lines = posted.calls[0]["embeds"][0]["description"].splitlines()
    assert re.fullmatch(r"Next: r-2, 6 runs, until <t:\d+:f>", lines[1])
    assert re.fullmatch(r"1 more queued, all done around <t:\d+:f>", lines[2])
    started = named("r-2", "running", done=0, total=6)
    notify.result_started(started)
    assert len(posted.calls) == 1  # told with the end before it
    notify.result_started(started)
    assert len(posted.calls) == 2  # a later start of it is told again


def test_a_pause_by_hand_is_not_told(lab_files, monkeypatch):
    from lab import results

    notify.save({"discord": "https://discord.com/api/webhooks/1/abc"})
    posted = Posted()
    monkeypatch.setattr(notify.requests, "post", posted)
    monkeypatch.setattr(results, "queued", list)
    monkeypatch.setattr(notify, "_remaining", lambda *a: None)
    for name in ("_statuses", "_verdict", "_host_limit", "_properties"):
        monkeypatch.setattr(notify, name, lambda d: None)
    monkeypatch.setattr(notify, "_failed_checks", lambda d, e: None)
    for cause in ("the queue was paused", "r-9 was put first"):
        d = result("interrupted")
        d.meta = {"interruptions": [{"cause": cause}]}
        notify.result_ended(d)
        d.status["state"] = "running"
        notify.result_started(d)
    assert not posted.calls
    d = result("interrupted")
    d.meta = {"interruptions": [{"cause": "Less than 10 GB free on the disk."}]}
    notify.result_ended(d)
    assert "Interrupted: Less than 10 GB free" in posted.calls[0]["embeds"][0]["description"]


def test_a_reboot_with_nothing_queued_and_a_repeat_are_not_told(lab_files, monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "send", lambda embed, **kw: sent.append(embed["description"]))
    notify.lab_restarted(reboot=True, waiting=[])
    assert not sent
    notify.lab_restarted(reboot=True, waiting=["t-a"])
    notify.lab_restarted(reboot=True, waiting=["t-a"])
    assert len(sent) == 1 and "resumes t-a" in sent[0]


def test_a_model_check_calls_everyone_only_for_a_failure_or_a_missed_expectation(lab_files, monkeypatch):
    from lab import tla
    notify.save({"discord": "https://discord.com/api/webhooks/1/abc"})
    sent = []
    monkeypatch.setattr(notify, "send", lambda embed, mention=False, **kw: sent.append((embed["description"], mention)))
    files = {"MC.tla": "---- MODULE MC ----\n====\n", "cfg/a.cfg": "SPECIFICATION Spec\n"}
    violated = {"cfg/a.cfg": {"verdict": "failed", "error": "Error: Temporal properties were violated."}}
    plain = tla.start(files, title="BGP on a classic")
    tla._update(plain, state="done", results=violated)
    notify.check_ended(tla.check(plain))
    expects = tla.start({**files, "cfg/a.cfg": "SPECIFICATION Spec\n\\* expect: Inv violated\n"})
    tla._update(expects, state="done", results={"cfg/a.cfg": {"verdict": "ok"}})
    notify.check_ended(tla.check(expects))
    assert sent[0] == ("BGP on a classic: 1 violated", False) and sent[1][1] is True and "1 unexpected" in sent[1][0]
