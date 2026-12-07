from lab import analysis, config, problems, results, scenario
from lab.config import Experiment

OOM = "brussels, lyon took more than 512 MB and restarted"


def rested(found):
    """The problems other than runs without a rest value: these fake runs have no samples."""
    return [x for x in found if x["kind"] != "unmeasured"]


def result_with_problems():
    dataset = results.Dataset.create(Experiment.load(config.path("lab-smoke")), "t-problems")
    first, second, third = dataset.keys()[:3]
    dataset.write_run(first, {"status": "error", "message": OOM, "attempts": 3, "failures": [OOM, "x /noise/pause: 503 Server Error: Service Unavailable", OOM]}, [])
    dataset.write_run(second, {"status": "completed", "attempts": 2, "failures": [OOM], "events": []}, [])
    dataset.write_run(third, {"status": "failed", "events": [{"name": "expect", "passed": False, "step": 2, "t": 1.5, "problems": ["r1 misses 1 of 1 prefixes"]}]}, [])
    return dataset, (first, second, third)


def test_problems_say_which_runs_and_why_grouped_by_cause(lab_files):
    dataset, (first, second, third) = result_with_problems()
    groups = problems.grouped(problems.of(dataset))
    assert [(g["kind"], g["cause"], len(g["runs"])) for g in groups] == [("error", "memory", 1), ("check", "check", 1), ("unmeasured", "unmeasured", 2), ("retried", "memory", 1)]
    assert groups[0]["runs"][0]["failures"][1].endswith("Service Unavailable") and "Per router, MiB" in groups[0]["hint"]
    assert groups[2]["title"] == "Not measured" and groups[2]["runs"][0]["message"] == "no rest value: its metrics could not be computed"
    assert groups[3]["title"].endswith("then completed") and groups[3]["runs"][0]["run"] == second.index


def test_the_runs_tab_lists_the_problems_and_the_header_tells_them(client, lab_files, monkeypatch):
    dataset, _ = result_with_problems()
    # The fake runs have no samples to analyse.
    monkeypatch.setattr(analysis, "run_summary", lambda d: {})
    monkeypatch.setattr(analysis, "summary", lambda d: [])
    monkeypatch.setattr(analysis, "to_measure", lambda d: 0)
    page = client.get(f"/results/{dataset.name}?tab=runs").text
    assert 'id="problems"' in page and "Routers took more than their memory" in page and "Attempt 2: x /noise/pause" in page
    assert "completed only after a failed attempt" in page
    assert "r1 misses 1 of 1 prefixes" in page
    assert "Did not pass." not in page  # not finished: no verdict yet
    dataset.write_status({**dataset.status, "state": "finished"})
    page = client.get(f"/results/{dataset.name}?tab=runs").text
    assert "Did not pass." in page and "2 runs not measured, without a rest value." in page and "Passed:" not in page


def test_checks_that_fail_alike_in_many_runs_are_one_row():
    found = [{"topology": "t", "variant": "obgp-hp", "scenario": "s", "run": k, "kind": "check", "cause": "check", "step": step, "t": 17.1,
              "problems": [f"{r} misses 20 of 20 prefixes"]} for k in range(1, 11) for step, r in (("6.0", "r"), ("6.1", "q"))]
    group, = problems.grouped(found)
    row, = group["rows"]
    assert row["span"] == "1 to 10" and len(row["lines"]) == 1 and row["lines"][0]["problems"] == ["r misses 20 of 20 prefixes", "q misses 20 of 20 prefixes"]
    assert problems.spans([1, 2, 3, 5, 7, 8]) == "1 to 3, 5, 7 to 8"


ANNOUNCE_AND_CHECK = scenario.parse({"name": "s", "steps": [{"announce": {"rate": 1, "for": 1, "lifetime": 86400}}, {"expect": {"router": "all"}}]})


def test_a_run_that_reaches_less_than_bgp_or_loops_or_never_rests_broke_a_property(monkeypatch):
    from lab.results import RunKey

    e = Experiment.model_validate({"name": "x", "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "bgp", "mode": "bgp"}, {"name": "obgp-rp", "mode": "obgp-rp"}]})
    final = lambda held, looping=(), holed=(): {"name": "final", "t": 9, "stable": True, "prefixes": 1, "held": held, "stale": {r: 0 for r in held},
                                                "loops": len(looping), "holes": len(holed), "looping": list(looping), "holed": list(holed)}
    p = "10.0.0.0/24"
    runs = {RunKey("t", "bgp", "s", 1): {"status": "completed", "events": [final({"r1": 1, "r3": 1})]},
            RunKey("t", "obgp-rp", "s", 1): {"status": "completed", "events": [
                final({"r1": 1, "r3": 0}, looping=[p]),
                {"name": "expect", "step": "1", "t": 8, "passed": False, "allowed": True, "routers": ["r3"], "prefixes": "all", "problems": ["r3 misses 1 of 1 prefixes"]}]}}
    monkeypatch.setattr(type(e), "scenario_of", lambda self, case: ANNOUNCE_AND_CHECK)
    meta = {"predictions": {"t|s": {"obgp-rp": {"runs": 20, "converged": 20, "failed": [3]}}}}
    dataset = type("D", (), {"experiment": e, "meta": meta, "keys": lambda self: list(runs), "is_done": lambda self, k: k in runs, "run": lambda self, k: runs[k]})()

    # BGP at rest: the fewer routes of r3 are compared, and the check allowed to fail for r3, which the simulator failed too, foretold them.
    monkeypatch.setattr(analysis, "run_summary", lambda d: {})
    found = {(x["variant"], x["cause"]): x for x in rested(problems.broken(dataset))}
    assert set(found) == {("obgp-rp", "loops"), ("obgp-rp", "reach")}
    assert found["obgp-rp", "reach"]["message"] == "r3 0 of 1" and found["obgp-rp", "reach"]["predicted"]
    assert not found["obgp-rp", "loops"]["predicted"]  # no check of forwarding was allowed to fail

    # BGP never at rest: no reference, said as such, never a comparison with a moment of an oscillation.
    monkeypatch.setattr(analysis, "run_summary", lambda d: {str(RunKey("t", "bgp", "s", 1)): {"oscillates": 1}})
    found = {(x["variant"], x["cause"]) for x in rested(problems.broken(dataset))}
    assert found == {("bgp", "rest-end"), ("obgp-rp", "loops"), ("obgp-rp", "reference")}
    titles = {g["title"] for g in problems.grouped(rested(problems.broken(dataset)))}
    # The simulator answered for OBGP, not for BGP: its restlessness has no answer, which fails like one not predicted.
    assert titles == {"Routes still change at the end, no answer of the simulator", "Loops at rest, not predicted", "No BGP run at rest to compare with, not predicted"}
    # BGP's run still to come: nothing is judged against it or alone, only what OBGP's run shows by itself.
    dataset.is_done = lambda k: k.variant != "bgp"
    dataset.keys = lambda: [k for k in runs if k.variant != "bgp"]
    assert {(x["variant"], x["cause"]) for x in rested(problems.broken(dataset))} == {("obgp-rp", "loops")}
    for k in ("is_done", "keys"):
        delattr(dataset, k)
    # Never asked, BGP's restlessness is told, not judged.
    dataset.status, dataset.meta = {"state": "finished"}, {}
    told = rested(problems.broken(dataset))
    assert next(x for x in told if x["cause"] == "rest-end")["predicted"] is None
    assert problems.verdict(dataset, told)["reasons"] == ["1 run broke a property the simulator did not predict"]  # OBGP's, not BGP's


def test_black_holes_and_stale_routes_count_without_bgp_and_the_way_to_rest_is_checked(monkeypatch):
    from lab.results import RunKey

    e = Experiment.model_validate({"name": "x", "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "bgp", "mode": "bgp"}, {"name": "obgp-rp", "mode": "obgp-rp"}]})
    resolution = 2 * e.sampling_of("obgp-rp").interval
    final = lambda holed=(), stale=0: {"name": "final", "t": 9, "stable": True, "prefixes": 1, "held": {"r1": 1}, "stale": {"r1": stale},
                                       "loops": 0, "holes": len(holed), "looping": [], "holed": list(holed)}
    bgp, obgp = RunKey("t", "bgp", "s", 1), RunKey("t", "obgp-rp", "s", 1)
    runs = {bgp: {"status": "completed", "events": [final()]},
            obgp: {"status": "completed", "events": [final(holed=["10.0.0.0/24"], stale=2)]}}
    dataset = type("D", (), {"experiment": e, "keys": lambda self: list(runs), "is_done": lambda self, k: k in runs, "run": lambda self, k: runs[k]})()
    # BGP oscillates: OBGP's black hole and withdrawn routes count on their own.
    # On the way OBGP loops longer than BGP beyond the resolution, holes no longer, and waits without a route.
    monkeypatch.setattr(analysis, "run_summary", lambda d: {
        str(bgp): {"oscillates": 1, "loops_s": 1.0, "holes_s": 3.0},
        str(obgp): {"loops_s": 1.0 + resolution + 0.5, "holes_s": 3.0 + resolution, "blocked_s": resolution + 1.5, "blocked_max": 2}})
    found = {(x["variant"], x["cause"]): x["message"] for x in rested(problems.broken(dataset))}
    assert set(found) == {("bgp", "rest-end"), ("obgp-rp", "holes-alone"), ("obgp-rp", "stale-alone"), ("obgp-rp", "loops-way"), ("obgp-rp", "blocked")}
    assert "BGP at most 1 s in 1 runs" in found["obgp-rp", "loops-way"] and "up to 2 prefixes" in found["obgp-rp", "blocked"]
    assert "beyond the 1 s refresh pruning waits by design" in found["obgp-rp", "blocked"]
    # Blocking within the wait for a route refresh is the design, not a problem.
    monkeypatch.setattr(analysis, "run_summary", lambda d: {str(bgp): {"oscillates": 1}, str(obgp): {"blocked_s": 1.0, "blocked_max": 2}})
    assert ("obgp-rp", "blocked") not in {(x["variant"], x["cause"]) for x in rested(problems.broken(dataset))}
    # Without BGP's measure of this seed, loops on the way are not judged.
    monkeypatch.setattr(analysis, "run_summary", lambda d: {str(bgp): {"oscillates": 1}, str(obgp): {"loops_s": 9.0}})
    assert ("obgp-rp", "loops-way") not in {(x["variant"], x["cause"]) for x in rested(problems.broken(dataset))}
    # Holes where BGP loops longer: no packet is lost longer than in BGP, no problem.
    monkeypatch.setattr(analysis, "run_summary", lambda d: {str(bgp): {"oscillates": 1, "loops_s": 22.4, "holes_s": 0.0},
                                                            str(obgp): {"loops_s": 12.5, "holes_s": 3.7}})
    assert ("obgp-rp", "holes-way") not in {(x["variant"], x["cause"]) for x in rested(problems.broken(dataset))}
    # Holes each shorter than the resolution, longer than BGP's in sum: no more than reading the routers one after another.
    monkeypatch.setattr(analysis, "run_summary", lambda d: {
        str(bgp): {"oscillates": 1, "loops_s": 0.0, "holes_s": 1.076, "loops_beyond_s": 0.0, "holes_beyond_s": 0.0},
        str(obgp): {"loops_s": 0.0, "holes_s": 1.78, "loops_beyond_s": 0.0, "holes_beyond_s": 0.0}})
    assert ("obgp-rp", "holes-way") not in {(x["variant"], x["cause"]) for x in rested(problems.broken(dataset))}
    monkeypatch.setattr(analysis, "run_summary", lambda d: {
        str(bgp): {"oscillates": 1, "loops_s": 0.0, "holes_s": 1.0, "loops_beyond_s": 0.0, "holes_beyond_s": 0.3},
        str(obgp): {"loops_s": 0.0, "holes_s": 1.0, "loops_beyond_s": 0.0, "holes_beyond_s": 0.3 + resolution + 0.5}})
    found = {(x["variant"], x["cause"]): x["message"] for x in rested(problems.broken(dataset))}
    assert "each beyond the resolution" in found["obgp-rp", "holes-way"]
    # A final check skipped for a large table is told.
    runs[obgp] = {"status": "completed", "events": [{"name": "final", "t": 9, "stable": True, "prefixes": 3000, "skipped": "more than 2000 prefixes"}]}
    assert ("obgp-rp", "unchecked") in {(x["variant"], x["cause"]) for x in rested(problems.broken(dataset))}


def test_sessions_that_fall_without_a_step_for_it_are_a_problem(monkeypatch):
    from lab.results import RunKey

    e = Experiment.model_validate({"name": "x", "topologies": ["noble-eu"], "scenarios": ["fill-60"], "variants": [{"name": "bgp", "mode": "bgp"}]})
    key = RunKey("t", "bgp", "s", 1)
    runs = {key: {"status": "completed", "events": []}}
    dataset = type("D", (), {"experiment": e, "keys": lambda self: list(runs), "is_done": lambda self, k: k in runs, "run": lambda self, k: runs[k]})()
    monkeypatch.setattr(analysis, "run_summary", lambda d: {str(key): {"flaps": 2, "sessions_down_end": 0}})
    assert [x["message"] for x in rested(problems.broken(dataset))] == ["sessions fell 2 times, counted at both ends"]
    runs[key]["events"] = [{"name": "down", "mode": "cut", "routers": ["r1"], "t": 3.0}]  # a step took them down
    assert rested(problems.broken(dataset)) == []


def test_paths_against_the_relations_count_beyond_what_bgp_leaks(monkeypatch):
    from lab.results import RunKey

    e = Experiment.model_validate({"name": "x", "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "bgp", "mode": "bgp"}, {"name": "obgp-rp", "mode": "obgp-rp"}]})
    final = lambda valleys: {"name": "final", "t": 9, "stable": True, "prefixes": 1, "held": {"r1": 1, "r2": 1}, "stale": {},
                             "loops": 0, "holes": 0, "looping": [], "holed": [], "valleys": valleys}
    runs = {RunKey("t", "bgp", "s", 1): {"status": "completed", "events": [final({"r1": 1})]},
            RunKey("t", "obgp-rp", "s", 1): {"status": "completed", "events": [final({"r1": 1, "r2": 3})]}}
    dataset = type("D", (), {"experiment": e, "keys": lambda self: list(runs), "is_done": lambda self, k: k in runs, "run": lambda self, k: runs[k]})()
    monkeypatch.setattr(analysis, "run_summary", lambda d: {})
    # The leak BGP has too, by the scenario's policies, is no problem: only what OBGP adds.
    assert [(x["cause"], x["message"]) for x in rested(problems.broken(dataset))] == [("policy", "r2 routes 3 prefixes against the relations, BGP 0")]
    assert [x["predicted"] for x in rested(problems.broken(dataset))] == [False]
    # Where the simulator saw the mode leak in some order, the leak is predicted, with or without BGP at rest.
    dataset.meta = {"predictions": {"t|s": {"obgp-rp": {"converged": 20, "runs": 20, "findings": {"leaked": 2}}}}}
    assert [x["predicted"] for x in rested(problems.broken(dataset))] == [True]
    runs[RunKey("t", "bgp", "s", 1)]["events"][0]["stable"] = False
    assert [(x["cause"], x["predicted"]) for x in rested(problems.broken(dataset)) if x["variant"] == "obgp-rp"] == [("policy-alone", True)]


def test_a_check_foretells_only_its_own_kind_and_the_simulator_foretells_unrest(monkeypatch):
    from lab.results import RunKey

    e = Experiment.model_validate({"name": "x", "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "bgp", "mode": "bgp"}, {"name": "obgp-rp", "mode": "obgp-rp"}]})
    p = "10.0.0.0/24"
    final = lambda held, looping=(): {"name": "final", "t": 9, "stable": True, "prefixes": 1, "held": held, "stale": {},
                                      "loops": len(looping), "holes": 0, "looping": list(looping), "holed": []}
    # A forwarding check allowed to fail that found a missing route foretells no loop.
    allowed = {"name": "expect", "t": 8, "passed": False, "allowed": True, "routers": ["r1"], "forwarding": True, "problems": ["r1 misses 1 of 1 prefixes"]}
    bgp, obgp = RunKey("t", "bgp", "s", 1), RunKey("t", "obgp-rp", "s", 1)
    runs = {bgp: {"status": "completed", "events": [final({"r1": 1})]}, obgp: {"status": "completed", "events": [final({"r1": 1}, [p]), allowed]}}
    meta = {"predictions": {"t|s": {"bgp": {"converged": 4, "runs": 20, "endless": 16}, "obgp-rp": {"converged": 0, "runs": 20}}}}
    dataset = type("D", (), {"experiment": e, "meta": meta, "keys": lambda self: list(runs), "is_done": lambda self, k: k in runs, "run": lambda self, k: runs[k]})()
    monkeypatch.setattr(analysis, "run_summary", lambda d: {str(bgp): {"oscillates": 1, "hold_churn": 900.0, "rest_s": 120.0}, str(obgp): {"oscillates": 0}})
    found = {(x["variant"], x["cause"]): x for x in rested(problems.broken(dataset))}
    assert not found["obgp-rp", "loops"]["predicted"]
    # BGP without rest where the simulator rests in 4 of 20 orders: the hypothesis.
    assert found["bgp", "rest-end"]["predicted"] and "rests in 4 of 20 orders, repeats without end in 16" in found["bgp", "rest-end"]["message"]
    # OBGP at rest where the simulator never rests: a deviation between the two.
    assert "never does in 20 orders" in found["obgp-rp", "rest-unforeseen"]["message"]
    # The simulator has no timers: with an MRAI that rest is no deviation.
    dataset.experiment = e.model_copy(update={"bgp": e.bgp.model_copy(update={"mrai": 30})})
    assert ("obgp-rp", "rest-unforeseen") not in {(x["variant"], x["cause"]) for x in rested(problems.broken(dataset))}
    # BGP without rest where the simulator always rests: with an MRAI not predictable, told and not failing the result.
    meta["predictions"]["t|s"]["bgp"] = {"converged": 20, "runs": 20}
    timed = next(x for x in rested(problems.broken(dataset)) if x["variant"] == "bgp")
    assert timed["predicted"] is None and timed["unanswered"] is False and "MRAI" in timed["why"]
    meta["predictions"]["t|s"]["bgp"] = {"converged": 4, "runs": 20, "endless": 16}
    dataset.experiment = e
    assert problems.no_rest_predicted(dataset, bgp) and not problems.no_rest_predicted(dataset, RunKey("t", "other", "s", 1))
    # A scenario with random targets has a prediction per run, which goes first.
    meta["predictions"]["t|s#1"] = {"bgp": {"converged": 20, "runs": 20}}
    assert not problems.no_rest_predicted(dataset, bgp) and problems.no_rest_predicted(dataset, RunKey("t", "bgp", "s", 2))
    del meta["predictions"]["t|s#1"]
    # Without rest at the end, in a step and at the final check: one problem, each told inside it.
    runs[bgp] = {"status": "completed", "events": [{**final({"r1": 1}), "stable": False}], "measurements": [{"step": 3, "t": 5, "stable": False}]}
    no_rest = [x for x in rested(problems.broken(dataset)) if x["variant"] == "bgp"]
    assert [x["cause"] for x in no_rest] == ["rest-end"] and len(no_rest[0]["failures"]) == 3


def test_expect_none_counts_withdrawn_routes_still_held():
    # After a withdrawal nothing is announced: a route still held is the problem, not a pass.
    from lab import scenario
    from lab.runner import check_routes
    e = scenario.Expect(router="all", prefixes="none")
    route = {"from": "r2", "as_path": [65001]}
    assert check_routes(e, set(), {"r1": {"10.0.0.0/24": route}, "r2": {}}, None) == ["r1 holds 1 prefixes"]
    assert check_routes(e, set(), {"r1": {}}, None) == []


def test_a_loss_foretold_by_a_check_of_some_origins_is_predicted_only_where_the_simulator_failed_it(monkeypatch):
    from lab.results import RunKey

    run = {"events": [{"name": "expect", "step": "1", "allowed": True, "routers": ["x-c"], "prefixes": "all", "of": "one-table-sources",
                       "problems": ["x-c misses 30 of 30 prefixes"]}]}
    e = Experiment.model_validate({"name": "x", "topologies": ["noble-eu"], "scenarios": ["fill-60"], "variants": [{"name": "obgp-rp", "mode": "obgp-rp"}]})
    monkeypatch.setattr(type(e), "scenario_of", lambda self, case: ANNOUNCE_AND_CHECK)
    key = RunKey("t", "obgp-rp", "s", 1)
    told = lambda failed: type("D", (), {"experiment": e, "path": f"p{failed}", "meta": {"predictions": {"t|s": {"obgp-rp": {"runs": 20, "converged": 20, "failed": failed}}}}})()
    assert problems._predicted(told([2]), key, run, {"x-c"}, "reach") is True
    # The scenario allows it, the simulator never fails it: not predicted. Without an answer on the check: none.
    assert problems._predicted(told([0]), key, run, {"x-c"}, "reach") is False
    assert problems._predicted(told([]), key, run, {"x-c"}, "reach") is None
    assert problems.allowed_predicted(told([2]), key, run) is True and problems.allowed_predicted(told([0]), key, run) is False


def test_a_loop_on_the_way_the_simulator_saw_is_predicted():
    from lab.results import RunKey

    meta = {"predictions": {"t|s": {"obgp-rp": {"converged": 20, "runs": 20, "findings": {"transient-loop": 20}}}}}
    e = Experiment.model_validate({"name": "x", "topologies": ["bad-gadget"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "obgp-rp", "mode": "obgp-rp"}]})
    dataset = type("D", (), {"experiment": e, "meta": meta})()
    assert problems.way_predicted(dataset, RunKey("t", "obgp-rp", "s", 1), "loops-way")
    assert not problems.way_predicted(dataset, RunKey("t", "obgp-rp", "s", 1), "holes-way")
    # Asked before the simulator looked at the way: nothing foretold.
    meta["predictions"]["t|s"]["obgp-rp"].pop("findings")
    assert not problems.way_predicted(dataset, RunKey("t", "obgp-rp", "s", 1), "loops-way")


def test_a_completed_run_without_a_rest_value_is_not_measured_and_says_why(monkeypatch):
    from lab.results import RunKey

    e = Experiment.model_validate({"name": "x", "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "bgp", "mode": "bgp"}]})
    keys = [RunKey("t", "bgp", "s", i) for i in (1, 2, 3, 4)]
    runs = {k: {"status": "completed", "events": []} for k in keys}
    dataset = type("D", (), {"experiment": e, "keys": lambda self: list(runs), "is_done": lambda self, k: k in runs, "run": lambda self, k: runs[k]})()
    quiet = e.quiet_s("bgp")
    monkeypatch.setattr(analysis, "run_summary", lambda d: {
        str(keys[0]): {"oscillates": 0, "settle_s": 4.0},  # measured, at rest
        str(keys[1]): {"settle_s": 4.0},  # the hold after the last step too short to judge
        str(keys[2]): {"oscillates": 0, "settle_s": None},
        str(keys[3]): {"oscillates": 1, "rest_s": 30.0},  # no rest: a property, not unmeasured
    })
    found = {x["run"]: x for x in problems.broken(dataset)}
    assert set(found) == {2, 3, 4}
    assert found[2]["kind"] == "unmeasured" and found[2]["message"] == f"no rest value: its samples after the last step span less than {quiet:g} s at rest, {3 * quiet:g} s still changing"
    assert found[3]["kind"] == "unmeasured" and found[3]["message"] == f"no rest value: the routes never stayed unchanged for {quiet:g} s"
    assert found[4]["kind"] == "property" and found[4]["message"] == "30 s after the last step"


def test_a_finished_result_passes_only_without_errors_unmeasured_runs_and_unforeseen_problems():
    where = {"topology": "t", "variant": "v", "scenario": "s"}
    d = lambda state, meta={}, done=True: type("D", (), {"status": {"state": state}, "meta": meta, "keys": lambda self: [1],
                                                       "is_done": lambda self, k: done})()
    assert problems.verdict(d("running"), []) == {"passed": None, "reasons": [], "told": []}
    assert problems.verdict(d("finished"), []) == {"passed": True, "reasons": [], "told": []}
    # A foretold property and a retried run do not fail it.
    ok = [{**where, "run": 1, "kind": "property", "predicted": True}, {**where, "run": 2, "kind": "retried"}]
    assert problems.verdict(d("finished"), ok)["passed"] is True
    found = ok + [{**where, "run": 3, "kind": "error"}, {**where, "run": 4, "kind": "unmeasured"}, {**where, "run": 5, "kind": "unmeasured"},
                  {**where, "run": 6, "kind": "check", "predicted": False}, {**where, "run": 6, "kind": "check", "predicted": False},
                  {**where, "run": 7, "kind": "property", "predicted": False}]
    assert problems.verdict(d("finished"), found) == {"passed": False, "reasons": [
        "1 run ended in an error", "2 runs not measured", "1 run failed a check the simulator did not predict", "1 run broke a property the simulator did not predict"],
        "told": []}
    # Without an answer, after an error or a timeout, a failed check fails it. Where the simulator cannot play it, it is told.
    unanswered = {**where, "run": 8, "kind": "check", "predicted": None, "unanswered": True}
    cannot = {**where, "run": 9, "kind": "property", "predicted": None, "unanswered": False, "why": "mixed mode"}
    assert problems.verdict(d("finished"), ok + [unanswered, cannot]) == {"passed": False, "reasons": ["1 run failed a check without a simulator answer"],
                                                                           "told": ["1 run failed a check or broke a property the simulator cannot play, not predictable"]}
    assert problems.verdict(d("finished"), ok + [cannot])["passed"] is True
    assert problems.look({"status": "failed"}, [unanswered]) == "failed" and problems.look({"status": "failed"}, [cannot]) == "unjudged"
    # The runner marks a run failed on any failed check: one the simulator predicted looks predicted.
    assert problems.look({"status": "failed"}, [{**where, "run": 1, "kind": "check", "predicted": True}]) == "allowed"


def test_a_result_without_a_run_fails_and_an_imported_one_is_not_judged():
    d = lambda meta={}, done=True: type("D", (), {"status": {"state": "finished"}, "meta": meta, "keys": lambda self: [1],
                                                 "is_done": lambda self, k: done})()
    assert problems.verdict(d(done=False), []) == {"passed": False, "reasons": ["no run ran on this host"], "told": []}
    assert problems.verdict(d({"imported": {"from": "original/"}}), [])["passed"] is None


def test_without_a_prediction_only_bgp_and_mixed_modes_go_unjudged(monkeypatch):
    from lab.results import RunKey

    e = Experiment.model_validate({"name": "x", "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "bgp", "mode": "bgp"}, {"name": "obgp-rp", "mode": "obgp-rp"},
                                                {"name": "random-rp", "mode": "random-rp", "share": 0.5}]})
    final = {"name": "final", "t": 9, "stable": False, "prefixes": 1, "held": {"r1": 1}, "stale": {}, "loops": 0, "holes": 0, "looping": [], "holed": []}
    runs = {RunKey("t", v, "s", 1): {"status": "completed", "events": [final]} for v in ("bgp", "obgp-rp", "random-rp")}
    dataset = type("D", (), {"experiment": e, "meta": {}, "keys": lambda self: list(runs), "is_done": lambda self, k: k in runs, "run": lambda self, k: runs[k],
                             "status": {"state": "finished"}})()
    monkeypatch.setattr(analysis, "run_summary", lambda d: {str(k): {"oscillates": 1} for k in runs})
    told = rested(problems.broken(dataset))
    assert {x["variant"]: x["predicted"] for x in told if x["cause"] == "rest-end"} == {"bgp": None, "obgp-rp": False, "random-rp": None}
    # OBGP is to come to rest: without a prediction its restlessness still fails the verdict. Never asked, BGP is told.
    assert problems.verdict(dataset, told)["reasons"] == ["1 run broke a property the simulator did not predict"]
    # Asked, the simulator failed on BGP: no answer, which fails as well. One it cannot translate is told.
    dataset.meta = {"predictions": {"t|s": {"unsupported": ["the simulator took longer than 1 h"]}}}
    from lab import simulate
    monkeypatch.setattr(simulate, "to_instances", lambda *a: [])
    monkeypatch.setattr(simulate.topologies, "load", lambda name: {})
    monkeypatch.setattr(type(e), "scenario_of", lambda self, case: ANNOUNCE_AND_CHECK)
    problems._CANNOT.clear()
    told = rested(problems.broken(dataset))
    assert {x["variant"]: x.get("unanswered") for x in told if x["cause"] == "rest-end"} == {"bgp": True, "obgp-rp": None, "random-rp": False}
    assert "1 run broke a property without a simulator answer" in problems.verdict(dataset, told)["reasons"]

    def cannot(*a):
        raise simulate.Unsupported(["step 3 (replay): has no counterpart"])
    monkeypatch.setattr(simulate, "to_instances", cannot)
    problems._CANNOT.clear()
    told = rested(problems.broken(dataset))
    assert {x["variant"]: x.get("unanswered") for x in told if x["cause"] == "rest-end"} == {"bgp": False, "obgp-rp": None, "random-rp": False}
    # Fewer routes than BGP in a case it cannot play: told, as OBGP does not promise BGP's reach.
    runs[RunKey("t", "bgp", "s", 1)]["events"] = [{**final, "stable": True, "held": {"r1": 1}}]
    runs[RunKey("t", "obgp-rp", "s", 1)]["events"] = [{**final, "stable": True, "held": {"r1": 0}}]
    monkeypatch.setattr(analysis, "run_summary", lambda d: {})
    reach = [x for x in problems.broken(dataset) if x["cause"] == "reach"]
    assert [(x["variant"], x["predicted"], x.get("unanswered")) for x in reach] == [("obgp-rp", None, False)]


def test_a_commit_has_to_choose_and_send_what_the_baseline_of_its_mode_did_beyond_timing():
    from lab.results import RunKey

    e = Experiment.model_validate({"name": "x", "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "base", "mode": "obgp-rp", "ref": "abc"}, {"name": "new", "mode": "obgp-rp", "ref": "def"},
                                                {"name": "aa", "mode": "obgp-rp", "ref": "abc"},
                                                {"name": "bgp", "mode": "bgp", "ref": "abc"}, {"name": "bgp-new", "mode": "bgp", "ref": "def"},
                                                {"name": "alone", "mode": "obgp-sp"}],
                                   "primary": {"metric": "cpu_s_mean", "baseline": "base"}})
    # Every mode alike: bgp-new against the first bgp, not only the primary baseline's mode.
    assert problems.twins_of(e) == {"new": ("base", "aa"), "aa": ("base", None), "bgp-new": ("bgp", None)}
    net = lambda d: {"status": "completed", "events": [{"name": "final", "t": 9, "stable": True, "digests": d}]}
    feed = lambda d: {"status": "completed", "events": [{"name": "final", "t": 9, "stable": True, "feed": True,
                                                         "output": {f: {"digest": x} for f, x in d.items()}}]}
    assert problems.rest_differs(net({"r1": "a", "r2": "b"}), net({"r1": "a", "r2": "c"})) == ["r2"]
    assert problems.rest_differs(feed({"f1": "a"}), feed({"f1": "a"})) == []
    unstable = net({"r1": "x"})
    unstable["events"][0]["stable"] = False
    assert problems.rest_differs(unstable, net({"r1": "a"})) is None  # not at rest: nothing to compare
    # f2 differs in the A/A pair too, timing. f3 differs only with the new commit.
    runs = {RunKey("t", "base", "s", 1): feed({"f1": "a", "f2": "b", "f3": "c"}), RunKey("t", "new", "s", 1): feed({"f1": "a", "f2": "z", "f3": "z"}),
            RunKey("t", "aa", "s", 1): feed({"f1": "a", "f2": "y", "f3": "c"}),
            RunKey("t", "bgp", "s", 1): net({"r1": "a"}), RunKey("t", "bgp-new", "s", 1): unstable}
    dataset = type("D", (), {"experiment": e, "meta": {}, "keys": lambda self: list(runs), "is_done": lambda self, k: k in runs,
                             "run": lambda self, k: runs[k]})()
    broken = problems.broken(dataset, known={})
    found = [(x["variant"], x["cause"], x["message"]) for x in broken if x["cause"].startswith("output")]
    # How the routes were compared is a note, no failure: the verdict does not count it, the routes differing does.
    assert {x["cause"]: x["kind"] for x in broken if x["cause"].startswith("output")} == {"output": "property", "output-unchecked": "note"}
    note = next(g for g in problems.grouped(broken) if g["kind"] == "note")
    assert (note["title"], note["hint"]) == ("No routes at rest to compare with the baseline",
                                             "Told, no failure: how the routes at rest were compared with the baseline.")
    assert ("new", "output", "1 feeders get routes of another length or kind than in base: f3, beyond 1 that differ in aa, the same commit as base") in found
    assert ("bgp-new", "output-unchecked", "no routes at rest to compare with bgp: a run was not at rest or had no final check") in found
    assert not [f for f in found if f[0] == "aa"]  # its own differences are timing, told in the others
    # Before the A/A run of a seed is done, or without its rest, the commit is not blamed for routes timing may choose.
    del runs[RunKey("t", "aa", "s", 1)]
    found = [(x["variant"], x["cause"], x["message"]) for x in problems.broken(dataset, known={}) if x["variant"] == "new" and x["cause"].startswith("output")]
    assert found == [("new", "output-unchecked", "2 feeders get other routes than in base, the run of aa for this seed is not done yet")]
    runs[RunKey("t", "aa", "s", 1)] = unstable
    found = [(x["variant"], x["cause"], x["message"]) for x in problems.broken(dataset, known={}) if x["variant"] == "new" and x["cause"].startswith("output")]
    assert found == [("new", "output-unchecked", "2 feeders get other routes than in base, the run of aa for this seed was not at rest or had no final check")]


def test_the_oracle_judges_the_quality_of_the_routes_where_a_run_kept_it_not_the_paths_timing_chose():
    final = lambda **x: {"status": "completed", "events": [{"name": "final", "t": 9, "stable": True, **x}]}  # noqa: E731
    # Other exact routes, as timing chooses among equal paths, but the same quality: no difference.
    a = final(digests={"r1": "x"}, qualities={"r1": "q"})
    b = final(digests={"r1": "y"}, qualities={"r1": "q"})
    assert problems.rest_differs(a, b) == []
    assert problems.rest_differs(a, final(digests={"r1": "x"}, qualities={"r1": "worse"})) == ["r1"]
    fed = lambda d, q: final(feed=True, output={"f1": {"digest": d, "quality": q}})  # noqa: E731
    assert problems.rest_differs(fed("x", "q"), fed("y", "q")) == [] and problems.rest_differs(fed("x", "q"), fed("x", "p")) == ["f1"]
    assert problems.rest_differs(final(digests={"r1": "x"}), final(digests={"r1": "y"})) == ["r1"]  # older runs: the exact routes


def test_the_final_check_names_the_prefixes_a_router_lost_against_bgp():
    from lab.runner import held_bits
    ordered = ["10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"]
    final = {"announced": ordered, "held_bits": {"r1": held_bits({"10.0.0.0/24": {}, "10.0.2.0/24": {}}, ordered), "r2": held_bits({}, ordered)}}
    bgp = {"announced": ordered, "held_bits": {"r1": held_bits(dict.fromkeys(ordered, {}), ordered), "r2": held_bits({"10.0.1.0/24": {}}, ordered)}}
    assert problems.held_prefixes(final) == {"r1": {"10.0.0.0/24", "10.0.2.0/24"}, "r2": set()}
    assert problems.lost_prefixes(final, bgp) == {"r1": ["10.0.1.0/24"], "r2": ["10.0.1.0/24"]}
    assert problems.lost_prefixes(final, bgp, most=0) == {} and problems.lost_prefixes({}, bgp) == {}  # too many, or not kept


def test_routes_that_vary_between_runs_of_the_baseline_compare_by_a_shift_of_their_totals_paired_by_seed():
    from lab.results import RunKey
    problems._SHIFTS.clear()
    e = Experiment.model_validate({"name": "x", "runs": 8, "topologies": ["t"], "scenarios": ["s"],
                                   "variants": [{"name": "base", "mode": "obgp-rp", "ref": "abc"}, {"name": "new", "mode": "obgp-rp", "ref": "def"},
                                                {"name": "aa", "mode": "obgp-rp", "ref": "abc"}]})
    run = lambda length, peers=20: {"status": "completed", "events": [{"name": "final", "t": 9, "stable": True,  # noqa: E731
                                                                       "shape": {"r1": [1000, length, 10, peers, 30]}}]}
    noise = [-3, 1, 4, -2, 0, 2, -1, 3]
    def dataset_of(new_lengths, runs=8, aa_peers=20):
        found = {RunKey("t", "base", "s", i): run(3000 + n) for i, n in enumerate(noise, 1)}
        found |= {RunKey("t", "aa", "s", i): run(3000 - n, aa_peers + (i if aa_peers != 20 else 0)) for i, n in enumerate(noise, 1)}
        found |= {RunKey("t", "new", "s", i): run(x) for i, x in enumerate(new_lengths[:runs], 1)}
        return type("D", (), {"experiment": e, "path": f"p{new_lengths}{runs}{aa_peers}", "keys": lambda self: list(found),
                              "is_done": lambda self, k: k in found, "run": lambda self, k: found[k]})()
    key = RunKey("t", "new", "s", 1)
    # Every seed longer than the mean of baseline and A/A: a shift, told with its size, its share and the Holm-corrected p.
    shifted = problems.shape_shift(dataset_of([3700, 3650, 3780, 3720, 3690, 3710, 3705, 3695]), key, "base", "aa")
    assert shifted["shifted"] == ["path length summed by +703.75 (+23 %, p = 0.039)"] and shifted["slight"] == []
    # The same direction in every seed but below 1 % of the total: told as slight, no failure.
    slight = problems.shape_shift(dataset_of([3010, 3012, 3009, 3011, 3010, 3013, 3008, 3010]), key, "base", "aa")
    assert slight["shifted"] == [] and slight["slight"] == ["path length summed by +10.25 (+0.34 %, p = 0.039)"]
    # One seed beyond, the others within: no shift.
    assert problems.shape_shift(dataset_of([3700, 3001, 2999, 3002, 2998, 3000, 3001, 2999]), key, "base", "aa")["shifted"] == []
    # The null check: where the A/A twin shifts from the baseline itself, that total is not judged.
    unsteady = problems.shape_shift(dataset_of([3700, 3650, 3780, 3720, 3690, 3710, 3705, 3695], aa_peers=60), key, "base", "aa")
    assert unsteady["unsteady"] == ["from peers"] and unsteady["shifted"] == shifted["shifted"]
    # Seven seeds cannot reach 5 % after Holm across the five totals: too few, not judged.
    assert problems.shape_shift(dataset_of([3700] * 7, runs=7), key, "base", "aa") == {"few": True, "seeds": 7}
    assert problems.shape_shift(dataset_of([3700]), key, "base", None) is None  # no A/A twin: timing not told apart
    # While the result runs and seeds are missing, a shift is told as preliminary, judged once all seeds are done.
    assert problems._running(type("D", (), {"status": {"state": "running"}})()) and not problems._running(type("D", (), {"status": {"state": "stopped"}})())


def test_a_long_list_reads_short_on_a_page_and_whole_for_agents():
    assert problems.listed(["a", "b"]) == "a, b"
    assert problems.listed([f"as{i}" for i in range(8)]) == "as0, as1, as2, as3, as4, and 3 more"
    held = [f"as{i} 1 of 2" for i in range(9)]
    found = [{"topology": "t", "variant": "obgp-rp", "scenario": "s", "run": run, "kind": "property", "cause": "reach",
              "message": ", ".join(held), "brief": problems.listed(held), "items": held, "failures": [", ".join(held)], "predicted": False}
             for run in (1, 2)]
    row = problems.rows(found)[0]
    # One line for both runs, short, with the whole list folded below it. message and failures stay whole for agents.
    assert row["span"] == "1 to 2" and row["lines"] == [{"message": "as0 1 of 2, as1 1 of 2, as2 1 of 2, as3 1 of 2, as4 1 of 2, and 4 more",
                                                         "all": held}]
    assert found[0]["message"].count(",") == 8


def test_without_rest_as_foretold_the_way_to_rest_is_not_judged(monkeypatch):
    from lab.results import RunKey

    e = Experiment.model_validate({"name": "x", "topologies": ["noble-eu"], "scenarios": ["fill-60"],
                                   "variants": [{"name": "bgp", "mode": "bgp"}, {"name": "bgp-pn", "mode": "bgp", "per_neighbor": True}]})
    final = {"name": "final", "t": 210, "stable": False, "prefixes": 1, "held": {"r1": 1}, "loops": 0, "holes": 0}
    bgp, ns = RunKey("t", "bgp", "s", 1), RunKey("t", "bgp-pn", "s", 1)
    runs = {k: {"status": "completed", "events": [final]} for k in (bgp, ns)}
    meta = {"predictions": {"t|s": {m: {"converged": 6, "settled": 6, "runs": 40, "findings": {}} for m in ("bgp", "bgp-pn")}}}
    dataset = type("D", (), {"experiment": e, "meta": meta, "keys": lambda self: list(runs), "is_done": lambda self, k: k in runs,
                             "run": lambda self, k: runs[k]})()
    # NS-BGP oscillates as BGP does, its packets end without a route far longer: as long as the run, not a way to rest.
    monkeypatch.setattr(analysis, "run_summary", lambda d: {
        str(bgp): {"oscillates": 1, "rest_s": 180, "loops_s": 200.0, "holes_s": 7.0},
        str(ns): {"oscillates": 1, "rest_s": 180, "loops_s": 67.0, "holes_s": 209.0}})
    causes = lambda: {(x["variant"], x["cause"]) for x in rested(problems.broken(dataset))}  # noqa: E731
    assert ("bgp-pn", "rest-end") in causes() and ("bgp-pn", "holes-way") not in causes()
    # Where the simulator always came to rest, the run's way is judged.
    meta["predictions"]["t|s"]["bgp-pn"].update(converged=40, settled=40)
    assert ("bgp-pn", "holes-way") in causes()
