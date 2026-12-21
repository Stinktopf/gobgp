"""The queue of results, run one at a time by a supervised worker process.

The worker is `lab resume <result>` in its own session, so it keeps
running when the web server restarts. A result whose worker vanished
while running, e.g. after a reboot, is resumed automatically, as is one
interrupted: ended by anything but Stop, such as a shutdown of the host.
After a boot results wait BOOT_WAIT_S. One whose worker fails before it
starts is marked failed instead of retried.
Whether a result runs is told by the cluster lock, which its runner holds.
"""

import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import threading
import time

from .. import cluster, config, host, simulate, simulation, tla
from ..config import write_atomic
from ..results import BOOT_WAIT_S, Dataset, pause_file, queue_file, queued

log = logging.getLogger("lab")
AGAIN = "again:"  # a queue item: the simulator's new answer for a result, see enqueue_again


def next_file():
    """There while a result waits to run next: the running one ends after its run, then the queue goes on by itself."""
    return pause_file().with_name("queue.next")


def gpu_file():
    return config.SETTINGS / "gpu-seen"


def gpu_seen() -> float | None:
    """When others last used a GPU, as a Unix time."""
    try:
        return float(gpu_file().read_text())
    except (OSError, ValueError):
        return None


class Jobs:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.worker: subprocess.Popen | None = None
        self.terminated: subprocess.Popen | None = None  # a worker ended on purpose, e.g. by a pause: not a failure
        self.cluster_control = None

    def queue(self) -> list[str]:
        return queued()  # a damaged file counts as empty

    def results_queue(self) -> list[str]:
        """The queued results, without the searches and new answers of the simulator, which need no cluster."""
        return [n for n in self.queue() if not n.startswith(("sim:", "tla:", AGAIN))]

    def _save(self, names: list[str]) -> None:
        queue_file().parent.mkdir(parents=True, exist_ok=True)
        write_atomic(queue_file(), json.dumps(names))

    def enqueue(self, name: str) -> None:
        with self.lock:
            dataset = Dataset.find(name)
            if problem := dataset.kept():
                raise ValueError(problem)
            if dataset.status.get("state") != "running":  # Resume on the running result: it runs on, and stays so
                dataset.write_status({**dataset.status, "state": "queued"})
            if name not in (queue := self.queue()):
                self._save(queue + [name])

    def enqueue_again(self, name: str) -> None:
        """Queues the simulator's new answer for a result that does not run, as "again:<result>", and puts it first:
        a running result ends its run and goes on after it, see run_next."""
        with self.lock:
            dataset = Dataset.find(name)
            if not dataset:
                raise ValueError(f"No result {name}.")
            if dataset.status.get("state") in ("running", "queued") or name in self.queue():
                raise ValueError(f"{name} runs or waits in the queue: it keeps the predictions it began with.")
            if (simulate.again(dataset) or {}).get("state") not in ("queued", "running"):
                simulate.again_changed(dataset, state="queued", pid=None, phase=None, done=0, total=0, timed_out=[], error=None)
            if AGAIN + name not in (queue := self.queue()):
                self._save(queue + [AGAIN + name])
        self.run_next(AGAIN + name)

    def answering(self) -> Dataset | None:
        """The result whose new answer the simulator plays now, in a worker of this queue, also one started before
        a restart of the web server. A simulator left by a worker that vanished is stopped."""
        for name in self.queue():
            if name.startswith(AGAIN) and (dataset := Dataset.find(name[len(AGAIN):])):
                state = simulate.again(dataset) or {}
                if state.get("state") not in ("queued", "running") or not state.get("pid"):
                    continue
                if simulation.same_process(state.get("pid"), state.get("born")):
                    return dataset
                for group, born in state.get("groups") or []:
                    simulation.kill_group(group, born)
        return None

    def _end_again(self, dataset: Dataset, state: str) -> None:
        """Ends the simulator's new answer for a result: its worker and simulators stop, its state is state."""
        now = simulate.again(dataset) or {}
        if now.get("state") not in ("queued", "running"):
            return
        for group, born in now.get("groups") or []:
            simulation.kill_group(group, born)
        if simulation.same_process(now.get("pid"), now.get("born")):
            os.kill(now["pid"], signal.SIGTERM)
        if self.worker and self.worker.poll() is None and self.worker.args[-2:] == ["again", dataset.name]:
            self._terminate()
        simulate.again_changed(dataset, state=state, pid=None, groups=[])

    def reorder(self, names: list[str]) -> None:
        """Puts the waiting datasets in the given order; the running one stays first."""
        with self.lock:
            queue = self.queue()
            active = self.active()
            first = [queue[0]] if active and queue and queue[0] == active.name else []
            waiting = [n for n in queue if n not in first]
            ordered = [n for n in names if n in waiting] + [n for n in waiting if n not in names]
            self._save(first + ordered)

    def run_next(self, name: str) -> None:
        """Puts a waiting result before all others, before the running one too: that one ends after its current run,
        interrupted as by a pause, and goes on right after. The queue goes on by itself, a paused one stays paused."""
        with self.lock:
            queue = self.queue()
            if name not in queue and f"sim:{name}" in queue:  # a search by its id, as start_simulation names it
                name = f"sim:{name}"
            if name not in queue and f"tla:{name}" in queue:  # a model check by its id, as start_model_check names it
                name = f"tla:{name}"
            if name not in queue:
                raise ValueError(f"{name} does not wait in the queue.")
            active = self.active()
            rest = [n for n in queue if n != name]
            if active and active.name != name and active.name not in rest:  # started on the command line
                rest = [active.name] + rest
            self._save([name] + rest)
            if active and active.name != name and not self.paused():
                next_file().write_text(name)
                pause_file().write_text(f"{name} was put first")  # the runner ends between two runs, as on a pause, with this reason

    def handing_over(self) -> str:
        """The result that runs next once the running one ended its run, empty when none waits so."""
        try:
            return next_file().read_text().strip()
        except OSError:
            return ""

    def paused(self) -> bool:
        return pause_file().exists() and not self.handing_over()

    def pause_reason(self) -> str:
        """Why the lab paused the queue itself, empty when a person did."""
        try:
            return pause_file().read_text().strip()
        except OSError:
            return ""

    def pause(self) -> None:
        """Pauses the queue: the running result ends after its current run and
        stays first, interrupted, and nothing new starts until the queue
        resumes. So a host can be restarted between two runs. Stop ends at once."""
        with self.lock:
            pause_file().parent.mkdir(parents=True, exist_ok=True)
            pause_file().write_text("")  # a person paused it: no reason shown
            next_file().unlink(missing_ok=True)  # a hand-over waiting becomes a pause
            if running := cluster.holding():
                if running[0] == "__maintenance__":
                    return
                if running[0] not in (queue := self.queue()):  # started on the command line
                    self._save([running[0]] + queue)
                # The runner sees the pause between two runs and ends interrupted.
            elif answering := self.answering():
                self._end_again(answering, "queued")  # it plays again from the start on resume
            elif (search := simulation.running()) and _searching(search):
                simulation.requeue(search["id"])  # it runs again from the start on resume, not counted as a death
                simulation.kill_group(search.get("group"), search.get("group_born"))
                os.kill(search["pid"], signal.SIGTERM)
            elif (checking := tla.running()) and simulation.same_process(checking.get("pid"), checking.get("born")):
                tla.requeue(checking["id"])  # it goes on with the configurations left on resume
                tla.kill_running(checking)
            elif self.worker and self.worker.poll() is None:
                self._terminate()  # started, but not yet running; it stays queued

    def held_back(self) -> bool:
        """Whether the queue has work but waits: paused, for an idle GPU or
        for Docker. The cluster may then stop when idle, the next result
        starts it."""
        return bool(self.queue()) and (self.paused() or self.gpu_wait_s() > 0 or self.boot_wait_s() > 0 or not host.docker_running())

    def boot_wait_s(self) -> float:
        """Seconds results still wait after the host booted, 0 for none: an
        admin may be at work, and Docker and the other users start first."""
        return max(0.0, BOOT_WAIT_S - host.uptime_s())

    def resume_queue(self) -> None:
        """Goes on in the same order, with the runs the paused result still misses."""
        with self.lock:
            if self.active():  # still stopping
                return
            for name in self.queue():
                if (dataset := Dataset.find(name)) and dataset.status.get("state") == "stopped":
                    dataset.write_status({**dataset.status, "state": "queued"})
            pause_file().unlink(missing_ok=True)
            next_file().unlink(missing_ok=True)

    def stop_all(self) -> None:
        """Cancels every result of the queue and stops the running one. Their runs are kept."""
        names = self.queue()
        active = self.active()
        if active and active.name not in names:
            names = [active.name] + names
        for name in reversed(names):  # the running one last, so that none of the others starts
            self.stop(name)
        with self.lock:
            pause_file().unlink(missing_ok=True)
            next_file().unlink(missing_ok=True)

    def active(self) -> Dataset | None:
        """The dataset that is running right now, started here or on the command line."""
        if self.worker and self.worker.poll() is None and self.worker.args[-3] == "lab.cli":  # a result, not the simulator
            return Dataset.find(self.worker.args[-1])
        name = cluster.holder()
        return Dataset.find(name) if name else None

    def stop(self, name: str) -> None:
        """Stops a result; it finishes the current phase and can be resumed later.
        A search of the simulator or its new answer for a result stops at once and leaves the queue."""
        if name.startswith(AGAIN):
            with self.lock:
                self._save([n for n in self.queue() if n != name])
                if dataset := Dataset.find(name[len(AGAIN):]):
                    self._end_again(dataset, "stopped")
            return
        if name.startswith("sim:"):
            try:
                simulation.stop(name[4:])
            except (LookupError, ValueError):
                self._save([n for n in self.queue() if n != name])
            return
        if name.startswith("tla:"):
            try:
                tla.stop(name[4:])
            except (LookupError, ValueError):
                self._save([n for n in self.queue() if n != name])
            return
        with self.lock:
            self._save([n for n in self.queue() if n != name])
            dataset = Dataset.find(name)
            if not dataset:
                return
            state, running = dataset.status.get("state"), cluster.holding()
            if running and running[0] == name:
                from ..runner import stop_requested

                stop_requested(dataset)  # else the SIGTERM would only interrupt it
                os.kill(running[1], signal.SIGTERM)  # the runner stops and writes "stopped"
                return
            if self.worker and self.worker.poll() is None and self.worker.args[-1] == name:
                self._terminate()  # started, but not yet running
            if state in ("queued", "running", "interrupted"):  # never started, interrupted, or its worker is gone
                dataset.write_status({**dataset.status, "state": "stopped"})

    def supervise(self) -> None:
        while True:
            try:
                with self.lock:
                    self._step()
                if self.cluster_control:
                    self.cluster_control.idle()
            except Exception:  # the queue must go on; the next step may succeed
                log.exception("supervising the queue")
            time.sleep(2)

    def gpu_wait_s(self) -> float:
        """The lab is a guest on a shared server: a running result ends, then
        the next one waits until a GPU used by others was idle for the set
        minutes. Seconds left, 0 for none. The last use is kept on disk, so
        that a restart of the web server does not shorten the wait."""
        from .cluster_control import gpu_quiet_minutes

        quiet = gpu_quiet_minutes() * 60
        if not quiet:
            return 0.0
        seen = gpu_seen()
        match host.gpu_in_use(host.now()):
            case None:  # not read yet after a start
                return float(quiet) if seen is None else max(0.0, seen + quiet - time.time())
            case True:
                seen = time.time()
                if (gpu_seen() or 0) < seen - 30:  # a write every 30 s is enough
                    gpu_file().parent.mkdir(parents=True, exist_ok=True)
                    write_atomic(gpu_file(), str(seen))
        return 0.0 if seen is None else max(0.0, seen + quiet - time.time())

    def _step(self) -> None:
        gpu_waiting = self.gpu_wait_s() > 0
        # A search of the simulator holds the queue as a result does, also when started before a restart of the web server.
        # A worker that runs a result, or a result that holds the cluster: what active() looks at.
        if cluster.holder() or (self.worker and self.worker.poll() is None) or simulation.running() or tla.running() or self.answering():
            return
        self._ended()
        if self.handing_over():  # the running result ended its run: the one put first starts. supervise holds the lock
            next_file().unlink(missing_ok=True)
            pause_file().unlink(missing_ok=True)
        if self.paused() and not self.queue():  # nothing left to hold back
            pause_file().unlink(missing_ok=True)
        if self.paused():
            return
        for name in self.queue():
            if name.startswith(AGAIN):
                dataset = Dataset.find(name[len(AGAIN):])
                if not dataset or (simulate.again(dataset) or {}).get("state") not in ("queued", "running"):
                    self._save([n for n in self.queue() if n != name])
                    continue
                # Like a search: no cluster needed, no experiment beside it. Running without its worker, e.g. after a reboot: from the start.
                with open(dataset.path / "again.log", "a") as out:
                    self.worker = subprocess.Popen([sys.executable, "-m", "lab.cli", "simulate", "again", dataset.name],
                                                   stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
                # Its process, so that a restart of the web server finds it before it writes its own.
                simulate.again_changed(dataset, pid=self.worker.pid, born=host.process_start(self.worker.pid))
                return
            if name.startswith("sim:"):
                try:
                    state = simulation.search(name[4:])["state"]
                except LookupError:
                    state = "gone"
                if state not in ("queued", "running"):
                    self._save([n for n in self.queue() if n != name])
                    continue
                # A search needs no cluster, but no experiment may run beside it: it would disturb the measurement.
                with open(simulation.folder() / f"{name[4:]}.log", "a") as out:  # the worker keeps its own copy
                    self.worker = subprocess.Popen([sys.executable, "-m", "lab.cli", "simulate", "resume", name[4:]],
                                                   stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
                return
            if name.startswith("tla:"):
                try:
                    state = tla.check(name[4:])["state"]
                except LookupError:
                    state = "gone"
                if state not in ("queued", "running"):
                    self._save([n for n in self.queue() if n != name])
                    continue
                # A model check needs no cluster, and no experiment runs beside it, as beside a search.
                if shutil.which("docker") and not host.docker_running():  # it would fail on every configuration
                    return
                with open(tla.worker_log(name[4:]), "a") as out:
                    self.worker = subprocess.Popen([sys.executable, "-m", "lab.cli", "tla", "resume", name[4:]],
                                                   stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
                return
            if cluster.manually_stopped():  # results wait for Start, searches before them need no cluster
                return
            dataset = Dataset.find(name)
            try:
                state = dataset.status["state"] if dataset else None
            except (OSError, ValueError, KeyError) as e:  # an unreadable status: failed, else the queue would wait on it forever
                log.error("%s: unreadable status, left out of the queue: %s", name, e)
                self._save([n for n in self.queue() if n != name])
                continue
            if not dataset or state in ("finished", "failed", "stopped"):
                # Done, or ended for a reason that needs attention.
                self._save([n for n in self.queue() if n != name])
                continue
            if gpu_waiting or self.boot_wait_s() > 0 or not host.docker_running():  # goes on by itself once it can
                return
            if low := host.low_disk(dataset.path):
                log.warning("%s Pausing the queue.", low)
                pause_file().parent.mkdir(parents=True, exist_ok=True)
                pause_file().write_text(low)
                return
            # Queued, interrupted, or running without a worker, e.g. after a reboot.
            with open(dataset.path / "worker.log", "a") as out:  # the worker keeps its own copy
                self.worker = subprocess.Popen(
                    [sys.executable, "-m", "lab.cli", "resume", name],
                    stdout=out, stderr=subprocess.STDOUT, start_new_session=True,
                )
            return

    def _terminate(self) -> None:
        """Ends the worker on purpose: _ended then marks nothing failed."""
        self.terminated = self.worker
        self.worker.terminate()
        self.worker.wait(timeout=10)

    def _ended(self) -> None:
        """Marks the result of a worker that failed before its runner took over as failed."""
        worker, self.worker = self.worker, None
        if not worker or worker.poll() is None or worker.returncode in (0, cluster.BUSY):
            return
        if worker is self.terminated:  # ended here on purpose, e.g. by a pause: its result stays queued
            self.terminated = None
            return
        if worker.args[-2] == "again":  # the simulator's new answer failed. Ended by a signal, as on a pause: it plays again
            if worker.returncode > 0 and (dataset := Dataset.find(worker.args[-1])) and (simulate.again(dataset) or {}).get("state") in ("queued", "running"):
                simulate.again_changed(dataset, state="failed", pid=None, groups=[],
                                       error=f"the worker ended with code {worker.returncode}, see again.log")
            return
        if worker.args[-2] == "resume" and worker.args[-3] == "simulate":
            # A search whose worker died before it began, e.g. at import: queued again, at most a few times.
            # Only a worker that never took the search up: one that did is counted where it is found dead, a pause not at all.
            try:
                simulation.died(worker.args[-1], f"the worker ended with code {worker.returncode} before it began", state="queued", pid=worker.pid)
            except LookupError:
                pass
            return
        if worker.args[-2] == "resume" and worker.args[-3] == "tla":  # ended by a signal, as on a pause: it stays queued
            # A model check whose worker died before it began: failed, else the queue would start it again and again.
            try:
                taken = tla.check(worker.args[-1])
                if worker.returncode > 0 and taken["state"] == "queued" and taken.get("pid") != worker.pid:  # never took it up
                    tla._update(worker.args[-1], state="failed", error=f"the worker ended with code {worker.returncode} before it began")
            except LookupError:
                pass
            return
        dataset = Dataset.find(worker.args[-1])
        if dataset and dataset.status.get("state") == "queued":
            error = f"the worker ended with code {worker.returncode} before it started; see worker.log"
            dataset.write_status({**dataset.status, "state": "failed", "error": error})
            log.error("%s: %s", dataset.name, error)


def _searching(search: dict) -> bool:
    """Whether the process that runs a search still does."""
    return simulation.same_process(search.get("pid"), search.get("born"))
