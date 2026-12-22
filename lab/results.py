"""Results of experiments, called datasets in the code.

results/private/<result>/ holds every result the lab makes. Each is in one
of three states: private, which the lab may still change, archived, frozen
for Zenodo with a manifest (see archive.py), or legacy, the paper's result
in results/public/, tracked in git. A result contains

    dataset.json                                   experiment, commits, host
    status.json                                    progress while it runs
    lab.log, worker.log                            what the runner logged
    analysis.json                                  cached metrics
    topologies/, scenarios/                        copies of the files it uses
    <topology>/<variant>/<scenario>/<run>/run.json         outcome and events
    <topology>/<variant>/<scenario>/<run>/samples.csv.gz   sampled counters
"""

import csv
import gzip
import json
import lzma
import os
import random
import shutil
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from . import cluster, config, scenario, topology
from .config import ROOT, Experiment, load_yaml, parsed_once, write_atomic

# A sample's next hops can be long: with a table per eBGP neighbor, each prefix names the route sent to every
# neighbor, half a megabyte on a large router. The csv module stops at 128 KiB by default, for every reader.
csv.field_size_limit(2**31 - 1)

STOP_FILE = "stop"  # in the folder of a result: a person stopped it; any other end of the runner interrupts it
RESULTS = ROOT / "results"
LEGACY = RESULTS / "public"  # the paper's result, the paper links this folder
PRIVATE = RESULTS / "private"
INDEX = RESULTS / "archived.json"  # the archived results on Zenodo, which the lab offers to fetch
MANIFEST = "manifest.json"  # an archived result's files and their digests
ZENODO = "zenodo.json"  # where an archived result is on Zenodo, beside it and outside its manifest


BOOT_WAIT_S = 15 * 60  # results wait this long after the host booted, see web/jobs.py
SAMPLE_FIELDS = [
    "t", "router", "destinations", "paths", "path_len_min", "path_len_avg", "path_len_max",
    "updates_rx", "updates_tx", "peers_rx", "suppressed", "known", "blocked", "adj_in", "rss_mb", "heap_mb", "heap_objects", "cpu_s",
    "alloc_mb", "metrics_age_s", "hops", "hops_ms", "flaps", "sessions_down", "flaps_by", "down_by",
    "updates_handled", "prefixes_rx",  # last: older samples end before them
]
TEXT_FIELDS = ("router", "peers_rx", "hops", "flaps_by", "down_by")
COUNTERS = ("destinations", "paths", "updates_rx")  # what changes while routes change


def queue_file() -> Path:
    """The queue of the web interface: names of results, the running one first."""
    return PRIVATE / "queue.json"


def pause_file() -> Path:
    """There while the queue is paused: nothing new starts."""
    return PRIVATE / "queue.paused"


def queued() -> list[str]:
    try:
        names = json.loads(queue_file().read_text())
    except (OSError, ValueError):
        return []
    return [n for n in names if isinstance(n, str)] if isinstance(names, list) else []


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


_RUNS: dict = {}  # run.json -> (its stamp, the run)
_DONE: dict[Path, tuple[tuple, dict]] = {}  # result folder -> (its status and file stamps, done_stamps)
_STATUSES: dict[Path, tuple[int, str]] = {}  # run.json -> (its stamp, how the run ended)


@dataclass(frozen=True)
class RunKey:
    topology: str
    variant: str
    scenario: str
    index: int

    @property
    def path(self) -> Path:
        return Path(self.topology, self.variant, self.scenario, str(self.index))

    def __str__(self) -> str:
        return f"{self.topology}/{self.variant}/{self.scenario}#{self.index}"


def folder_size(path) -> int:
    """Bytes of the files below path."""
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.stat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


def storage(used: dict[str, int]) -> dict:
    """Bytes of the results in each state, and the space left on their disk."""
    PRIVATE.mkdir(parents=True, exist_ok=True)
    disk = shutil.disk_usage(PRIVATE)
    return {**used, "free": disk.free, "total": disk.total}


def copy_files(path: Path, experiment: Experiment) -> None:
    """Copies of the topologies and scenarios, which keep a result reproducible."""
    for directory, names, source in (("topologies", experiment.topologies, topology.path),
                                     ("scenarios", experiment.scenarios, scenario.path)):
        (path / directory).mkdir(exist_ok=True)
        for n in names:
            shutil.copyfile(source(n), path / directory / f"{n}.yaml")


class Dataset:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.meta = json.loads((path / "dataset.json").read_text())

    @property
    def name(self) -> str:
        return self.path.name

    @property
    def state(self) -> str:
        """private, archived or legacy, see the top of this file."""
        if self.path.parent == LEGACY:
            return "legacy"
        return "archived" if (self.path / MANIFEST).exists() else "private"

    @property
    def zenodo(self) -> dict:
        """Where an archived result is on Zenodo: id, page, host, archive and, once published, DOI."""
        try:
            return json.loads((self.path / ZENODO).read_text())
        except (OSError, ValueError):
            return {}

    def set_zenodo(self, record: dict) -> None:
        write_atomic(self.path / ZENODO, json.dumps(record, indent=2))

    def kept(self) -> str | None:
        """Why the result stays as it is, if it does."""
        if self.state == "legacy":
            return "It is the paper's result and stays as it is."
        if self.state == "archived":
            return "It is on Zenodo and stays as it is." if self.zenodo else "It is archived. Unarchive it first."
        return None

    @property
    def stopping(self) -> bool:
        """Stopped by a person and still running: its runner ends the current phase first."""
        return self.status.get("state") == "running" and (self.path / STOP_FILE).exists()

    @property
    def status(self) -> dict:
        try:
            return json.loads((self.path / "status.json").read_text())
        except FileNotFoundError:
            return {"state": "finished"}

    @property
    def experiment(self) -> Experiment:
        # Validated once per version of the metadata: pages read it often.
        raw = self.meta["experiment"]
        if getattr(self, "_experiment", (None,))[0] is not raw:
            self._experiment = (raw, Experiment.model_validate(raw))
        return self._experiment[1]

    @property
    def commits(self) -> dict[str, str]:
        """The commit each variant was resolved to when the dataset was created."""
        return self.meta["commits"]

    def topology(self, name: str) -> dict:
        return topology.parse((self.path / "topologies" / f"{name}.yaml").read_text())

    def scenario(self, name: str) -> "scenario.Scenario":
        """A scenario as the result has it, with the value of its sweep if it is a case of one."""
        base, param, value = scenario.split_case(name)
        sc = scenario.parse(load_yaml((self.path / "scenarios" / f"{base}.yaml").read_text()))
        return scenario.with_param(sc, param, value, name) if param else sc

    @staticmethod
    def new_name(experiment: Experiment) -> str:
        """The name of a new result: the experiment and the minute, with -2, -3, … if taken."""
        base = f"{experiment.name}-{datetime.now():%Y%m%d-%H%M}"
        name, n = base, 1
        while Dataset.find(name) or (PRIVATE / name).exists() or (LEGACY / name).exists():
            n += 1
            name = f"{base}-{n}"
        return name

    @classmethod
    def create(cls, experiment: Experiment, name: str) -> "Dataset":
        if not config.path_ok(name):
            raise ValueError("Names use lowercase letters, digits and dashes.")
        experiment.check_files()
        cluster.check_modes(experiment)
        path = PRIVATE / name
        path.mkdir(parents=True)
        copy_files(path, experiment)
        meta = {
            "experiment": experiment.model_dump(mode="json"),
            "commits": {v.name: cluster.resolve(v.ref) for v in experiment.variants},
            "created": now(),
            "lab": {"commit": cluster.resolve("HEAD"), "dirty": bool(cluster.git("status", "--porcelain"))},
            "host": cluster.host(),
        }
        write_atomic(path / "dataset.json", json.dumps(meta, indent=2))
        dataset = cls(path)
        dataset.write_status({"state": "stopped"})  # until it is queued or runs
        return dataset

    @classmethod
    def _each(cls):
        """Every dataset folder, with whether this version of the lab reads it."""
        for base in (LEGACY, PRIVATE):
            for p in sorted(base.glob("*/dataset.json")):
                dataset = cls(p.parent)
                try:
                    _ = dataset.experiment, dataset.meta["created"]  # reading them validates them
                    yield dataset, True
                except (OSError, ValueError, KeyError, TypeError):  # older or damaged
                    yield dataset, False

    @classmethod
    def all(cls) -> list["Dataset"]:
        """All datasets in the current format, newest first."""
        return sorted((d for d, readable in cls._each() if readable), key=lambda d: d.meta["created"], reverse=True)

    @classmethod
    def older(cls) -> list["Dataset"]:
        """Datasets written by an older version of the lab, or damaged, which can only be deleted."""
        return [d for d, readable in cls._each() if not readable]

    @classmethod
    def find(cls, name: str) -> "Dataset | None":
        if not name or name.startswith(".") or Path(name).name != name:  # a folder of the results, never a path out of them
            return None
        for base in (PRIVATE, LEGACY):
            if (base / name / "dataset.json").exists():
                return cls(base / name)
        return None

    def busy(self) -> str | None:
        """Why the dataset cannot be deleted now, if it cannot."""
        if cluster.holder() == self.name:
            return "It is running. Stop it first."
        if self.name in queued():
            return "It is queued. Stop it first."
        from .archive import ARCHIVING
        if (archiving := ARCHIVING.get(self.name)) and not archiving["error"]:
            return "It is being archived."
        return None

    def delete(self) -> None:
        """Deletes a private dataset that does not run."""
        if problem := self.kept() or self.busy():
            raise ValueError(problem)
        shutil.rmtree(self.path)
        from . import marks

        marks.forget("result", self.name)  # its star and notes go with it

    def update(self, **fields) -> None:
        if problem := self.kept():
            raise ValueError(problem)
        self.meta.update(fields)
        write_atomic(self.path / "dataset.json", json.dumps(self.meta, indent=2))

    def keys(self) -> list[RunKey]:
        """All runs, with the variants interleaved so that drift over time
        affects them equally, in an order of their own in every round, drawn
        from the seed, so that none always runs first. Drawn once per experiment."""
        e = self.experiment
        if getattr(self, "_keys", (None,))[0] is e:
            return list(self._keys[1])
        out = []
        for t, s in e.combinations():
            for i in range(1, e.runs + 1):
                names = [v.name for v in e.variants if not v.records]
                random.Random(f"{e.seed}/{t}/{s}/{i}").shuffle(names)
                # A benchmark's recordings once, first: every run is fed from them.
                out += [RunKey(t, n, s, i) for n in ([v.name for v in e.variants if v.records] if i == 1 else []) + names]
        self._keys = (e, out)
        return list(out)

    def is_done(self, key: RunKey) -> bool:
        return (self.path / key.path / "run.json").exists()

    def statuses(self) -> dict[RunKey, str]:
        """How every finished run ended, at once: one look at each run's
        file, each status read once until its run changes. For pages that ask often."""
        out = {}
        for key, stamp in self.done_stamps().items():
            file = self.path / key.path / "run.json"
            try:
                if (kept := _STATUSES.get(file)) is None or kept[0] != stamp:
                    kept = _STATUSES[file] = (stamp, json.loads(file.read_text()).get("status", "completed"))
                out[key] = kept[1]
            except (OSError, ValueError):
                continue  # being written
        return out

    def done_stamps(self) -> dict[RunKey, int]:
        """When each finished run was written, in nanoseconds: one look at each run's file. Of a result that does
        not run, kept until its status or its file change, which every run that ends and every resume do."""
        if self.status.get("state") == "running":
            return self._done_stamps()
        try:
            seen = tuple((self.path / n).stat().st_mtime_ns for n in ("status.json", "dataset.json") if (self.path / n).exists())
        except OSError:
            return self._done_stamps()
        if (kept := _DONE.get(self.path)) is None or kept[0] != seen:
            kept = _DONE[self.path] = (seen, self._done_stamps())
        return dict(kept[1])

    def _done_stamps(self) -> dict[RunKey, int]:
        out = {}
        for key in self.keys():
            try:
                out[key] = (self.path / key.path / "run.json").stat().st_mtime_ns
            except OSError:
                continue  # not done
        return out

    def run(self, key: RunKey) -> dict:
        """A finished run as its file holds it, parsed once until the file changes: pages read every run several times
        per visit. Shared, so never to be changed."""
        return parsed_once(_RUNS, self.path / key.path / "run.json", lambda f: json.loads(f.read_text()))

    def samples(self, key: RunKey) -> list[dict]:
        """The samples of a run, with numbers parsed and missing counters as None:
        samples.csv.gz as the lab writes them, or samples.csv.xz of an archived result."""
        folder = self.path / key.path
        opened = lzma.open(folder / "samples.csv.xz", "rt", newline="") if (folder / "samples.csv.xz").exists() \
            else gzip.open(folder / "samples.csv.gz", "rt", newline="")
        with opened as f:
            return [
                {k: v if k in TEXT_FIELDS else (float(v) if v else None) for k, v in row.items()}
                for row in csv.DictReader(f)
            ]

    def write_run(self, key: RunKey, run: dict, samples: Iterable[dict]) -> None:
        directory = self.path / key.path
        directory.mkdir(parents=True, exist_ok=True)
        with gzip.open(directory / "samples.csv.gz", "wt", newline="") as f:
            writer = csv.DictWriter(f, SAMPLE_FIELDS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(samples)
        # run.json marks the run as done, so it is written last.
        write_atomic(directory / "run.json", json.dumps(run, indent=2))
        _DONE.pop(self.path, None)  # done now, whatever the status says

    def write_status(self, status: dict) -> None:
        write_atomic(self.path / "status.json", json.dumps(status, indent=2))
