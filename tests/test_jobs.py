import json

import pytest

from lab import config, results
from lab.config import Experiment
from lab.web import jobs as J


def waiting_result(name):
    path = results.PRIVATE / name
    path.mkdir(parents=True)
    e = Experiment.load(config.path("lab-smoke"))
    (path / "dataset.json").write_text(json.dumps({"experiment": e.model_dump(mode="json"), "commits": {}, "created": "2026-01-01"}))
    (path / "status.json").write_text(json.dumps({"state": "queued"}))
    return results.Dataset(path)


def test_a_cancelled_waiting_result_is_stopped(lab_files, monkeypatch):
    jobs = J.Jobs()
    jobs._save(["t-a", "t-b"])
    d = waiting_result("t-a")
    jobs.stop("t-a")
    assert jobs.queue() == ["t-b"] and d.status["state"] == "stopped"


def test_one_result_at_a_time_on_the_cluster(lab_files):
    from lab import cluster

    assert cluster.holder() is None
    claim = cluster.claim("t-a")
    assert cluster.holder() == "t-a"
    try:
        cluster.claim("t-b")
        raise AssertionError("claimed twice")
    except cluster.Busy as e:
        assert "t-a" in str(e)
    claim.close()
    assert cluster.holder() is None
    cluster.claim("t-b").close()


def test_the_queue_is_reordered(lab_files, monkeypatch):
    jobs = J.Jobs()
    monkeypatch.setattr(jobs, "active", lambda: type("D", (), {"name": "a"})())
    jobs._save(["a", "b", "c", "d"])
    jobs.reorder(["d", "a", "x", "b"])
    assert jobs.queue() == ["a", "d", "b", "c"]


def test_a_damaged_queue_starts_empty(lab_files, monkeypatch):
    results.queue_file().parent.mkdir(parents=True, exist_ok=True)
    results.queue_file().write_text('["a", ')
    assert J.Jobs().queue() == []


def test_a_stale_running_result_is_stopped(lab_files, monkeypatch):
    d = waiting_result("t-stale")
    d.write_status({"state": "running", "pid": 999999})  # its worker is gone
    J.Jobs().stop("t-stale")
    assert d.status["state"] == "stopped"


def test_a_worker_failing_before_it_starts_is_not_retried(lab_files, monkeypatch):
    import subprocess
    import sys

    d = waiting_result("t-early")
    jobs = J.Jobs()
    jobs._save(["t-early"])
    jobs.worker = subprocess.Popen([sys.executable, "-c", "raise SystemExit(1)", "t-early"])
    jobs.worker.wait()
    jobs._step()  # sees the ended worker and starts nothing
    assert d.status["state"] == "failed" and "worker.log" in d.status["error"]
    assert jobs.worker is None and jobs.queue() == []


def test_a_worker_ended_by_a_pause_before_it_ran_leaves_its_result_queued(lab_files, monkeypatch):
    import subprocess
    import sys

    d = waiting_result("t-paused")
    jobs = J.Jobs()
    jobs._save(["t-paused"])
    jobs.worker = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "t-paused"])
    jobs.pause()
    assert jobs.worker.returncode < 0
    jobs._step()
    assert d.status["state"] == "queued" and jobs.queue() == ["t-paused"]


def test_an_unreadable_status_leaves_the_queue_instead_of_holding_it(lab_files, monkeypatch, caplog):
    d = waiting_result("t-broken")
    waiting_result("t-next")
    (d.path / "status.json").write_text("{")
    jobs = J.Jobs()
    jobs._save(["t-broken", "t-next"])
    monkeypatch.setattr(J.host, "docker_running", lambda: True)
    monkeypatch.setattr(J.host, "uptime_s", lambda: 10**6)
    monkeypatch.setattr(J.subprocess, "Popen", lambda args, **kw: type("W", (), {"args": args, "poll": lambda self: None, "pid": 1})())
    jobs._step()
    assert jobs.queue() == ["t-next"] and jobs.worker.args[-1] == "t-next" and "unreadable status" in caplog.text


def test_resume_on_the_running_result_leaves_it_running(lab_files):
    d = waiting_result("t-runs")
    d.write_status({"state": "running", "pid": 1})
    J.Jobs().enqueue("t-runs")
    assert d.status["state"] == "running"


def test_a_result_that_runs_or_waits_is_not_deleted(lab_files, monkeypatch):
    from lab import cluster

    d = waiting_result("t-busy")
    J.Jobs()._save(["t-busy"])
    with pytest.raises(ValueError, match="queued"):
        d.delete()
    J.Jobs()._save([])
    monkeypatch.setattr(cluster, "holder", lambda: "t-busy")
    with pytest.raises(ValueError, match="running"):
        d.delete()


def test_the_lock_names_the_runner(lab_files):
    import os

    from lab import cluster

    claim = cluster.claim("t-a")
    assert cluster.holding() == ("t-a", os.getpid())
    claim.close()


def test_new_results_get_free_names(lab_files):
    e = Experiment.load(config.path("lab-smoke"))
    first = results.Dataset.new_name(e)
    (results.PRIVATE / first).mkdir(parents=True)
    assert results.Dataset.new_name(e) == f"{first}-2"


def test_a_paused_queue_starts_nothing_and_resumes_in_order(lab_files, monkeypatch):
    from lab import cluster

    monkeypatch.setattr(cluster, "holding", lambda: None)
    jobs = J.Jobs()
    a, b = waiting_result("t-a"), waiting_result("t-b")
    jobs._save(["t-a", "t-b"])
    jobs.pause()
    a.write_status({"state": "stopped"})  # as its runner writes when paused
    jobs._step()
    assert jobs.paused() and jobs.worker is None and jobs.queue() == ["t-a", "t-b"]
    jobs.resume_queue()
    assert not jobs.paused() and a.status["state"] == "queued" and b.status["state"] == "queued"


def test_cancel_all_empties_the_queue_and_keeps_the_runs(lab_files, monkeypatch):
    jobs = J.Jobs()
    a, b = waiting_result("t-a"), waiting_result("t-b")
    jobs._save(["t-a", "t-b"])
    jobs.pause()
    jobs.stop_all()
    assert jobs.queue() == [] and not jobs.paused()
    assert a.status["state"] == "stopped" and b.status["state"] == "stopped" and a.path.exists()


def test_cancel_all_stops_the_running_result_too(lab_files, monkeypatch):
    from lab import cluster

    a, b = waiting_result("t-a"), waiting_result("t-b")
    a.write_status({"state": "running", "done": 1, "total": 4})
    monkeypatch.setattr(cluster, "holding", lambda: ("t-a", 4242))
    killed = []
    monkeypatch.setattr(J.os, "kill", lambda pid, sig: killed.append(pid))
    jobs = J.Jobs()
    jobs._save(["t-a", "t-b"])
    jobs.stop_all()
    assert killed == [4242] and a.stopping  # its runner ends the phase first, the pages say "Stopping…" meanwhile
    assert jobs.queue() == [] and b.status["state"] == "stopped"
    from lab.web import common
    html = common.templates.get_template("partials/lab.html").render(active=a, left_s=None, machine=None)
    assert "Stopping…" in html and "/results/t-a/stop" not in html


def test_an_empty_queue_is_no_longer_paused(lab_files, monkeypatch):
    from lab import cluster

    monkeypatch.setattr(cluster, "holding", lambda: None)
    jobs = J.Jobs()
    jobs.pause()
    jobs._step()
    assert not jobs.paused()


def test_the_queue_is_paused_and_cancelled_on_the_command_line(lab_files, monkeypatch, capsys):
    import sys

    from lab import cli, cluster

    monkeypatch.setattr(cluster, "holding", lambda: None)
    waiting_result("t-a")
    J.Jobs()._save(["t-a"])
    for action, out in (("pause", "paused: t-a"), ("resume", "t-a"), ("cancel", "the queue is empty")):
        monkeypatch.setattr(sys, "argv", ["lab", "queue", action])
        try:
            cli.main()
        except SystemExit as e:
            assert not e.code
        assert capsys.readouterr().out.strip() == out


def test_no_result_starts_while_others_use_a_gpu_nor_shortly_after(lab_files, monkeypatch):
    from lab import cluster, host

    monkeypatch.setattr(cluster, "holding", lambda: None)
    started = []
    monkeypatch.setattr(J.subprocess, "Popen", lambda args, **kw: started.append(args[-1]))
    monkeypatch.setattr(host, "low_disk", lambda path: None)
    state = {"gpus": [{"name": "g", "util": 90.0, "memory_mb": 1.0, "total_mb": 2.0}]}
    monkeypatch.setattr(host, "now", lambda: state)
    clock = [1_000_000.0]
    monkeypatch.setattr(J.time, "time", lambda: clock[0])
    jobs = J.Jobs()
    waiting_result("t-a")
    jobs._save(["t-a"])
    jobs._step()
    state["gpus"][0]["util"] = 0.0
    clock[0] += 899
    jobs._step()
    assert started == [] and 0 < jobs.gpu_wait_s() <= 1
    restarted = J.Jobs()  # the web server starts again, the GPU is not read yet
    monkeypatch.setattr(host, "now", dict)
    assert restarted.gpu_wait_s() > 0
    monkeypatch.setattr(host, "now", lambda: state)
    clock[0] += 2
    jobs._step()
    assert started == ["t-a"]


def test_an_unreadable_gpu_counts_as_used_and_the_wait_can_be_turned_off(lab_files, monkeypatch):
    from lab import host
    from lab.web import cluster_control

    monkeypatch.setattr(host, "now", lambda: {"gpus": [], "gpu_error": True})
    assert 899 < J.Jobs().gpu_wait_s() <= 900
    cluster_control.save_gpu_quiet(0)
    assert J.Jobs().gpu_wait_s() == 0
    cluster_control.save_idle(45)
    assert cluster_control.gpu_quiet_minutes() == 0 and cluster_control.idle_minutes() == 45


def test_the_dock_and_settings_show_the_gpu_wait(client, monkeypatch):
    from lab import host
    from lab.web import app as web

    waiting_result("t-a")
    web.jobs._save(["t-a"])
    monkeypatch.setattr(host, "now", lambda: {"gpus": [{"name": "g", "util": 90.0, "memory_mb": 1.0, "total_mb": 2.0}]})
    dock = client.get("/partials/dock").text
    assert "Waiting for an idle GPU" in dock and "at least 15 min" in dock and "All done" not in dock
    assert 'value="15"' in client.get("/settings").text
    r = client.post("/settings/cluster/gpu", data={"minutes": "0"}, follow_redirects=False)
    assert "GPU+wait+saved" in r.headers["location"]
    assert "Waiting for an idle GPU" not in client.get("/partials/dock").text
    assert "between 0 and 1440" in client.post("/settings/cluster/gpu", data={"minutes": "5000"}, follow_redirects=False).headers["location"].replace("+", " ")


def test_a_full_disk_pauses_the_queue_with_its_reason(client, monkeypatch):
    from lab import cluster, host
    from lab.web import app as web

    monkeypatch.setattr(cluster, "holding", lambda: None)
    monkeypatch.setattr(host, "now", lambda: {"gpus": []})
    monkeypatch.setattr(host, "low_disk", lambda path: "Only 5 GB free for Docker at /var. The lab needs 20 GB.")
    monkeypatch.setattr(J.subprocess, "Popen", lambda *a, **kw: pytest.fail("started on a full disk"))
    waiting_result("t-a")
    web.jobs._save(["t-a"])
    web.jobs._step()
    assert web.jobs.paused() and "Only 5 GB free" in web.jobs.pause_reason()
    assert "Only 5 GB free for Docker" in client.get("/partials/dock").text
    web.jobs.resume_queue()
    web.jobs.pause()
    assert web.jobs.pause_reason() == ""  # paused by a person


def test_the_queue_waits_for_docker_and_goes_on_by_itself(lab_files, monkeypatch):
    from lab import cluster, host

    monkeypatch.setattr(cluster, "holding", lambda: None)
    started = []
    monkeypatch.setattr(J.subprocess, "Popen", lambda args, **kw: started.append(args[-1]))
    monkeypatch.setattr(host, "low_disk", lambda path: None)
    up = [False]
    monkeypatch.setattr(host, "docker_running", lambda: up[0])
    jobs = J.Jobs()
    waiting_result("t-a")
    jobs._save(["t-a"])
    jobs._step()
    assert started == [] and jobs.held_back() and not jobs.paused()
    up[0] = True
    jobs._step()
    assert started == ["t-a"]


def test_an_interrupted_result_stays_in_the_queue_and_goes_on(lab_files, monkeypatch):
    from lab import cluster, host

    monkeypatch.setattr(cluster, "holding", lambda: None)
    monkeypatch.setattr(host, "low_disk", lambda path: None)
    started = []
    monkeypatch.setattr(J.subprocess, "Popen", lambda args, **kw: started.append(args[-1]))
    d = waiting_result("t-a")
    d.write_status({"state": "interrupted"})  # e.g. the host shut down while it ran
    jobs = J.Jobs()
    jobs._save(["t-a"])
    jobs._step()
    assert started == ["t-a"] and jobs.queue() == ["t-a"]


def test_results_wait_after_the_host_booted(lab_files, monkeypatch):
    from lab import cluster, host

    monkeypatch.setattr(cluster, "holding", lambda: None)
    monkeypatch.setattr(host, "low_disk", lambda path: None)
    started = []
    monkeypatch.setattr(J.subprocess, "Popen", lambda args, **kw: started.append(args[-1]))
    uptime = [60.0]
    monkeypatch.setattr(host, "uptime_s", lambda: uptime[0])
    waiting_result("t-a")
    jobs = J.Jobs()
    jobs._save(["t-a"])
    jobs._step()
    assert started == [] and jobs.boot_wait_s() == results.BOOT_WAIT_S - 60 and jobs.held_back()
    uptime[0] = results.BOOT_WAIT_S + 1
    jobs._step()
    assert started == ["t-a"]


def test_a_stop_marks_the_result_before_its_runner_gets_sigterm(lab_files, monkeypatch):
    from lab import cluster, runner

    d = waiting_result("t-a")
    d.write_status({"state": "running"})
    monkeypatch.setattr(cluster, "holding", lambda: ("t-a", 4242))
    marked = []
    monkeypatch.setattr(J.os, "kill", lambda pid, sig: marked.append((pid, (d.path / runner.STOP_FILE).exists())))
    J.Jobs().stop("t-a")
    assert marked == [(4242, True)]


def test_a_pause_lets_the_running_result_end_its_run(lab_files, monkeypatch):
    from lab import cluster, runner

    d = waiting_result("t-a")
    monkeypatch.setattr(cluster, "holding", lambda: ("t-a", 4242))
    killed = []
    monkeypatch.setattr(J.os, "kill", lambda pid, sig: killed.append(pid))
    jobs = J.Jobs()
    jobs._save(["t-a"])
    jobs.pause()
    assert killed == [] and not (d.path / runner.STOP_FILE).exists() and jobs.paused()


def test_a_result_put_first_runs_before_the_running_one_which_goes_on_after(lab_files, monkeypatch):
    from lab import cluster

    jobs = J.Jobs()
    a = waiting_result("t-a")
    waiting_result("t-b"), waiting_result("t-c")
    jobs._save(["t-a", "t-b", "t-c"])
    running = {"on": True}
    monkeypatch.setattr(jobs, "active", lambda: a if running["on"] else None)
    monkeypatch.setattr(cluster, "holder", lambda: "t-a" if running["on"] else None)
    jobs.run_next("t-c")
    # The running one ends after its run, as on a pause, but the queue is not paused and goes on by itself.
    assert jobs.queue() == ["t-c", "t-a", "t-b"] and results.pause_file().read_text() == "t-c was put first"
    assert jobs.handing_over() == "t-c" and not jobs.paused()
    jobs._step()  # still running: nothing changes
    assert jobs.handing_over() == "t-c"
    running["on"] = False
    a.write_status({"state": "interrupted"})  # as its runner writes
    started = []
    monkeypatch.setattr(J.subprocess, "Popen", lambda args, **k: started.append(args[-1]) or type("P", (), {"poll": lambda self: None, "args": args})())
    monkeypatch.setattr(J.host, "docker_running", lambda: True)
    monkeypatch.setattr(J.host, "low_disk", lambda path: "")
    monkeypatch.setattr(jobs, "boot_wait_s", lambda: 0)
    monkeypatch.setattr(jobs, "gpu_wait_s", lambda: 0)
    import threading

    stepped = threading.Thread(target=lambda: [jobs.lock.acquire(), jobs._step(), jobs.lock.release()], daemon=True)
    stepped.start()  # as supervise steps: under the lock, which _step must not take again
    stepped.join(timeout=5)
    assert not stepped.is_alive(), "_step took the lock supervise holds"
    assert started == ["t-c"] and not results.pause_file().exists() and not jobs.handing_over()
    assert jobs.queue() == ["t-c", "t-a", "t-b"]


def test_a_pause_while_handing_over_keeps_the_queue_paused(lab_files, monkeypatch):
    jobs = J.Jobs()
    a, _ = waiting_result("t-a"), waiting_result("t-b")
    jobs._save(["t-a", "t-b"])
    monkeypatch.setattr(jobs, "active", lambda: a)
    jobs.run_next("t-b")
    jobs.pause()
    assert jobs.paused() and not jobs.handing_over() and jobs.queue() == ["t-b", "t-a"]
    with pytest.raises(ValueError):
        jobs.run_next("t-x")


def test_a_search_runs_next_by_its_id(lab_files):
    jobs = J.Jobs()
    waiting_result("t-a")
    jobs._save(["t-a", "sim:7"])
    jobs.run_next("7")
    assert jobs.queue() == ["sim:7", "t-a"]


def test_the_simulator_s_new_answer_runs_first_in_the_queue_alone_and_can_be_stopped(lab_files, monkeypatch):
    import os
    import subprocess
    import sys

    from lab import cluster, host, simulate

    monkeypatch.setattr(cluster, "holding", lambda: None)
    monkeypatch.setattr(host, "low_disk", lambda path: None)
    started, popen = [], subprocess.Popen
    from types import SimpleNamespace
    monkeypatch.setattr(J.subprocess, "Popen", lambda args, **kw: started.append(args[-3:]) or SimpleNamespace(pid=os.getpid(), poll=lambda: 0, args=args))
    done = waiting_result("t-done")
    done.write_status({"state": "finished"})
    waiting_result("t-b")
    jobs = J.Jobs()
    jobs._save(["t-b"])
    jobs.enqueue_again("t-done")
    assert jobs.queue() == ["again:t-done", "t-b"] and simulate.again(done)["state"] == "queued"
    assert jobs.results_queue() == ["t-b"]
    with pytest.raises(ValueError, match="runs or waits"):
        jobs.enqueue_again("t-b")
    jobs._step()
    assert started == [["simulate", "again", "t-done"]]
    # While its worker plays, nothing else starts, and it is no result running on the cluster.
    simulate.again_changed(done, state="running", pid=os.getpid(), born=host.process_start(os.getpid()), groups=[])
    assert jobs.answering().name == "t-done" and jobs.active() is None
    jobs._step()
    assert len(started) == 1
    from lab.web import agent

    monkeypatch.setattr(agent, "jobs", jobs)
    monkeypatch.setattr(agent.host, "now", lambda: {})
    simulate.again_changed(done, phase="every cell", done=3, total=80)
    assert agent.status()["running"] == {"result": "t-done", "state": "running", "simulator": True, "phase": "every cell",
                                         "orders_played": 3, "orders": 80}
    killed = []
    monkeypatch.setattr(J.os, "kill", lambda pid, sig: killed.append(pid))
    jobs.stop("again:t-done")
    assert killed == [os.getpid()] and jobs.queue() == ["t-b"] and simulate.again(done)["state"] == "stopped"
    # A worker that fails before it answers leaves why.
    simulate.again_changed(done, state="queued")
    jobs.worker = popen([sys.executable, "-c", "raise SystemExit(1)", "again", "t-done"])
    jobs.worker.wait()
    jobs._ended()
    assert simulate.again(done)["state"] == "failed" and "code 1" in simulate.again(done)["error"]
