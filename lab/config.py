"""Experiment configuration, loaded from experiments/*.yaml.

An experiment runs every scenario on every topology, for every variant of
the daemon, a number of times. Topologies and scenarios are referenced by
name; a result keeps copies of them, so later edits do not change it.
"""

import contextlib
import fcntl
import math
import os
import re
import tempfile
import threading
import urllib.request
from pathlib import Path
from typing import ClassVar, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ROOT = Path(__file__).resolve().parent.parent
DIRECTORY = ROOT / "experiments"
SETTINGS = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "obgp-lab"
# Names of topologies, scenarios and experiments; routers are Kubernetes services.
NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


def settings() -> Path:
    """The settings folder, made if missing. Only its owner may enter it: it holds
    passwords, tokens, keys and the proxy to the routers."""
    SETTINGS.mkdir(mode=0o700, parents=True, exist_ok=True)
    if SETTINGS.stat().st_mode & 0o077:
        SETTINGS.chmod(0o700)
    return SETTINGS


_locks: dict[Path, threading.Lock] = {}
_locks_guard = threading.Lock()


@contextlib.contextmanager
def locked(path: Path):
    """One writer of a file at a time, of the web, MCP and the command line alike.
    Hold it from load to save, so that no change of another writer gets lost.
    Not reentrant."""
    settings() if path.parent == SETTINGS else path.parent.mkdir(parents=True, exist_ok=True)
    with _locks_guard:
        lock = _locks.setdefault(path, threading.Lock())
    with lock, open(path.with_suffix(".lock"), "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def load_yaml(text: str):
    """YAML with the C parser of libyaml where it is installed, which is many times faster."""
    return yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))


# What the host keeps for Docker, Kubernetes and the system besides the lab,
# by default 4 threads and 4 GiB, and how many routers a thread keeps sampling:
# beyond about four, routers sample too seldom to measure (50 routers on 12
# threads did on 2026-10-02).
HOST_DEFAULTS = {"keep_cpus": 4, "keep_mb": 4096, "routers_per_cpu": 4}
HOST_KEEP_AT_LEAST = {"keep_cpus": 0, "keep_mb": 0}
_host: tuple | None = None


def host_settings() -> dict:
    """The settings of the host, from host.yaml in the settings: the share of
    a shared host the lab may take (cpus, memory_mb, all if missing), what it
    keeps free, and the routers per thread. Read once until the file changes."""
    global _host
    file = SETTINGS / "host.yaml"
    try:
        stamp = file.stat().st_mtime_ns
    except OSError:
        stamp = None
    if _host and _host[0] == (file, stamp):
        return dict(_host[1])
    try:
        data = load_yaml(file.read_text()) or {}
    except OSError:
        data = {}
    out = {**HOST_DEFAULTS, **{k: int(v) for k, v in data.items() if k in ("cpus", "memory_mb", *HOST_DEFAULTS)}}
    out.update({k: max(out[k], least) for k, least in HOST_KEEP_AT_LEAST.items()})  # a floor, whatever the file says
    _host = ((file, stamp), out)
    return dict(out)


def save_host(values: dict) -> None:
    """Saves the settings of the host, without those at their default."""
    data = {k: int(v) for k, v in values.items() if v is not None and HOST_DEFAULTS.get(k) != int(v)}
    settings()
    (SETTINGS / "host.yaml").write_text(yaml.safe_dump(data, sort_keys=False) if data else "")


def host_limit() -> dict:
    """How much of a shared host the lab may take, e.g. {cpus: 128, memory_mb: 524288}; empty for all of it."""
    return {k: v for k, v in host_settings().items() if k in ("cpus", "memory_mb")}


_checked: dict[str, tuple] = {}


def _inputs_stamp() -> tuple:
    """Changes whenever a topology or a scenario changes."""
    from . import scenario, topology

    return tuple((p.name, p.stat().st_mtime_ns) for d in (topology.DIRECTORY, scenario.DIRECTORY)
                 for p in sorted(Path(d).glob("*.yaml")))


def file_of(directory: Path, name: str) -> Path:
    """The YAML file of a name in a directory; ValueError for an invalid name."""
    if not NAME.fullmatch(name):
        raise ValueError(f"invalid name {name!r}")
    return directory / f"{name}.yaml"


def names_in(directory: Path) -> list[str]:
    return sorted(p.stem for p in directory.glob("*.yaml"))


def parsed_once(cache: dict, file: Path, parse):
    """A file parsed, again only once it changed: pages read the same files many times."""
    stat = file.stat()
    stamp = (stat.st_mtime_ns, stat.st_size)
    if (kept := cache.get(file)) is None or kept[0] != stamp:
        kept = cache[file] = (stamp, parse(file))
    return kept[1]


def names_kept(cache: dict, directory: Path) -> list[str]:
    """The names of the files in a directory, with the parsed ones of files gone forgotten."""
    for file in [f for f in cache if not f.exists()]:
        cache.pop(file, None)
    return names_in(directory)


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Cluster(Model):
    """Resources of the minikube cluster that runs all routers."""

    cpus: int = 20
    # At most: a smaller host gives what it has, and a topology runs if it fits in that.
    memory_mb: int = 14000
    # At least: below it the experiment does not run, for measurements that
    # depend on the memory limit, such as the RSS of full tables.
    memory_min_mb: int | None = Field(None, ge=1024)
    # Beyond this a single router is ended, not the node: a leak or a table
    # far larger than planned costs one run, not the cluster. A router of BGP
    # that oscillates grows to some 500 MiB, full tables need far more.
    router_limit_mb: int = Field(4096, ge=128)

    # Measured on 2026-10-01: an idle router pod takes 70 to 78 MB, mostly its
    # controller, and every received path some 2 to 2.6 KB more (167,000
    # paths of real prefixes on 30 routers). A router reserves ROUTER_MB,
    # Kubernetes itself SYSTEM_MB, a path PATH_KB. The node reports the
    # memory of the host, not of the profile, so the lab checks this itself.
    ROUTER_MB: ClassVar[int] = 96
    SYSTEM_MB: ClassVar[int] = 1536
    PATH_KB: ClassVar[float] = 3.0

    @model_validator(mode="after")
    def minimum(self):
        if self.memory_min_mb is not None and self.memory_min_mb > self.memory_mb:
            raise ValueError(f"memory_min_mb {self.memory_min_mb} is above memory_mb {self.memory_mb}")
        return self

    def routers(self) -> int:
        """How many routers fit."""
        return max(0, (self.memory_mb - self.SYSTEM_MB) // self.ROUTER_MB)


class Variant(Model):
    """A daemon under test: a git ref of this repository and the mode of its
    routers, see lab/modes.py. Random modes give the share of the routers
    that run OBGP. A variant can sample at its own interval, to check that
    sampling does not change what it measures, let refresh pruning wait
    before its first route refresh and give OBGP a table per neighbor."""

    name: str = Field(pattern=f"^{NAME.pattern}$")  # a folder of every result and a word in its pages
    ref: str = Field("HEAD", pattern=r"^[A-Za-z0-9_.][A-Za-z0-9_./^~@{}-]{0,199}$")  # a branch, tag or commit, never read as an option of git
    mode: str
    share: float | None = Field(None, gt=0, le=1)
    interval: float | None = Field(None, ge=0.01, description="Seconds between two samples, else the experiment's")
    refresh_delay: float | None = Field(None, gt=0, le=600, description="Seconds the first route refresh to a neighbor waits, else none")
    per_neighbor: bool = Field(False, description="A table per eBGP neighbor (GOBGP_OPERA_EXPORT=neighbor): OBGP per neighbor, with bgp NS-BGP, not in obgp-paper")
    records: bool = Field(False, description="In a benchmark: runs the workload and records what the router receives, the input of the others' feeds")

    @model_validator(mode="before")
    @classmethod
    def legacy(cls, data):
        """Variants before modes had obgp: true or false, OBGP as in the paper,
        and modes renamed since keep their meaning."""
        from . import modes

        if isinstance(data, dict) and "obgp" in data and "mode" not in data:
            data = {k: v for k, v in data.items() if k != "obgp"} | {"mode": "obgp-paper" if data["obgp"] else "bgp"}
        if isinstance(data, dict) and data.get("mode") in modes.RENAMED:
            data = data | {"mode": modes.RENAMED[data["mode"]]}
        return data

    @model_validator(mode="after")
    def check_mode(self):
        from . import modes

        random_ = modes.get(self.mode).pick == "random"
        if random_ and self.share is None:
            raise ValueError(f"{self.mode} needs a share of the routers")
        if not random_ and self.share is not None:
            raise ValueError(f"only random modes take a share, not {self.mode}")
        return self

    @property
    def obgp(self) -> bool:
        """Whether any router runs OBGP."""
        from . import modes

        return modes.get(self.mode).obgp

    @property
    def mixed(self) -> bool:
        from . import modes

        return modes.get(self.mode).inner is not None

    def label(self) -> str:
        from . import modes

        return modes.get(self.mode).label

    def summary(self) -> str:
        """The mode in words, e.g. "OBGP with refresh pruning on 50 % of the routers"."""
        from . import modes

        mode = modes.get(self.mode)
        delay = f", first refresh after {self.refresh_delay:g} s" if self.refresh_delay else ""
        delay += ", a table per neighbor" if self.per_neighbor else ""
        if mode.pick == "random":
            return f"{modes.get(mode.inner).label} on {self.share * 100:g} % of the routers{delay}"
        return mode.label + delay

    def modes_of(self, routers: dict, seed: int = 0) -> dict[str, str]:
        """The pure mode of every router of a topology in the run with this seed."""
        from . import modes

        try:
            return modes.assign(self.mode, routers, self.share, seed)
        except ValueError as problem:
            raise ValueError(f"variant {self.name}: {problem}") from None


class Bgp(Model):
    """BGP timers of every session, in seconds, and graceful restart. The
    MRAI holds back advertisements to other ASes, as routers commonly do
    (RFC 4271, 9.2.1.1); without it every change goes out at once."""

    hold_time: int = Field(90, ge=3)
    keepalive: int = Field(30, ge=1)
    connect_retry: int = Field(5, ge=1, description="Retry interval of a session that is down")
    graceful_restart: bool = Field(False, description="Peers keep the routes of a router that restarts gracefully")
    mrai: float = Field(0, ge=0, le=600, description="Seconds at least between two advertisements to another AS, 0 for none")
    refresh: float = Field(1, ge=0, le=600, description="Seconds at least between two route refreshes refresh pruning asks of one "
                                                       "neighbor, the prefixes waiting meanwhile in one")
    procs: int = Field(0, ge=0, le=64, description="Threads that run Go code in each gobgpd (its --cpus), 0 for one per CPU of the "
                                                   "cluster: with many routers on few CPUs fewer threads start their sessions without "
                                                   "starving Kubernetes")


class Sampling(Model):
    interval: float = Field(0.1, ge=0.01, description="Seconds between two samples of every router")
    stable_s: float = Field(3.0, gt=0, description="Seconds without route changes or updates that count as rest")
    profile_s: float = Field(0, ge=0, le=600, description="Seconds at most of CPU profiles of the routers with the most neighbors, in chunks of "
                                                         "5 s from the first announcing step until rest and its quiet time, 0 for none. "
                                                         "A profile cut before rest is kept but not measured")
    profile_routers: int = Field(1, ge=1, le=8, description="How many of the routers with the most neighbors keep CPU profiles")
    paths: bool = Field(True, description="The routers read their paths while they sample, for loops and black holes on the way and "
                                          "path lengths; false leaves those unmeasured and the routers' CPU their own")
    record_routers: int = Field(0, ge=0, le=8, description="How many of the routers with the most neighbors record every UPDATE they receive, "
                                                           "as MRT beside the run: the source of a feed. Recording costs them time, so such a "
                                                           "run measures them less exactly")

    def digits(self) -> int:
        """Decimals that times measured at this interval can show."""
        return max(0, -math.floor(math.log10(self.interval) + 1e-9))


class Sweep(Model):
    """One parameter of one scenario set to each value in turn, the others
    at the values the scenario gives them: one factor at a time."""

    scenario: str
    param: str
    values: list[float] = Field(min_length=2)

    @model_validator(mode="after")
    def check(self):
        if len(set(self.values)) != len(self.values):
            raise ValueError("every value only once")
        return self


class Speed(Model):
    """Whether a commit is faster than the baseline commit of its mode, by a
    rule set before the runs: the commits are variants that differ in their
    ref only. A candidate is faster where its paired shift of the metric lies
    below minus margin_pct of the baseline's median, at a level corrected for
    the number of comparisons, while it chooses and sends what the baseline
    does at rest, no guard gets worse by more than guard_pct, and an A/A
    variant of the baseline's own commit shows no shift of its own."""

    baseline: str = Field(pattern=r"^[A-Za-z0-9_.][A-Za-z0-9_./^~@{}-]{0,199}$", description="The ref of the baseline commit, in every mode; "
                                                                                       "each mode has it twice, the second its A/A variant")
    metric: str = Field("cpu_s_mean", description="The metric that tells speed, lower is faster")
    margin_pct: float = Field(gt=0, le=100, description="The smallest gain that counts, in percent of the baseline's median, "
                                                        "set from A/A pairs before the runs")
    guards: list[str] = Field(["settle_s", "rss_mean", "flaps"], description="Metrics that must not get worse")
    guard_pct: float = Field(10, ge=0, le=100, description="How much worse a guard may get, in percent of the baseline's median; "
                                                           "times also by their resolution")


REF = r"^[A-Za-z0-9_.][A-Za-z0-9_./^~@{}-]{0,199}$"


class Benchmark(Model):
    """Whether candidate commits are faster than a baseline commit, in one
    result: per mode the baseline, the baseline a second time (its A/A
    variant) and each candidate run the workload, the experiment's
    topologies and scenarios, on the whole network. With feed, the baseline
    first records what the router receives, once per mode, and the others
    get that router alone fed it again: one router on a fixed input. The
    variants, the speed rule and the profiles follow from it."""

    baseline: str = Field(pattern=REF, description="The ref of the baseline commit")
    candidates: list[str] = Field(min_length=1, max_length=4, description="The refs of the commits compared with it")
    modes: list[str] = Field(min_length=1, description="Modes as variants name them, e.g. obgp-rp-pn for OBGP with refresh pruning per neighbor")
    router: str = Field("busiest", description="The router profiled, and fed with feed: busiest for the one with the most neighbors")
    feed: bool = Field(False, description="One router alone on what it received in a recording of the baseline, instead of the whole network")
    schedule: Literal["flood", "paced"] = "flood"

    @field_validator("candidates")
    @classmethod
    def _refs(cls, refs: list[str]) -> list[str]:
        if bad := [r for r in refs if not re.match(REF, r)]:
            raise ValueError(f"not a git ref: {', '.join(bad)}")
        return refs

    def variants(self) -> list[dict]:
        """Per mode the recording, the baseline, its A/A variant and every candidate."""
        out = []
        for name in self.modes:
            mode, per_neighbor = (name[:-3], True) if name.endswith("-pn") else (name, False)
            base = {"mode": mode, "per_neighbor": per_neighbor}
            if self.feed:
                out.append({"name": f"{name}-record", "ref": self.baseline, "records": True, **base})
            out.append({"name": name, "ref": self.baseline, **base})
            out.append({"name": f"{name}-aa", "ref": self.baseline, **base})
            for i, ref in enumerate(self.candidates, 1):
                out.append({"name": f"{name}-new" if len(self.candidates) == 1 else f"{name}-new{i}", "ref": ref, **base})
        return out


class Primary(Model):
    """The comparison an experiment is about: a metric of the variants against a baseline, every
    variant but the baseline unless named, all on the same ground. Tested in every cell, each
    variant corrected by Holm across its cells. All other tests of the result are exploratory."""

    metric: str
    variants: list[str] = []
    baseline: str

    @model_validator(mode="before")
    @classmethod
    def _one_variant(cls, data):
        # results before 2026-11 name a single variant
        if isinstance(data, dict) and "variant" in data:
            data = {**{k: v for k, v in data.items() if k != "variant"}, "variants": [data["variant"]]}
        return data

    def compared(self, names: list[str]) -> list[str]:
        """The variants compared with the baseline, in the order of the experiment."""
        return [n for n in names if n != self.baseline and (not self.variants or n in self.variants)]


class Experiment(Model):
    name: str
    description: str = ""
    cluster: Cluster = Cluster()
    runs: int = Field(6, ge=1)  # five pairs can never reach p < 0.05
    seed: int = 42
    variants: list[Variant] = Field(min_length=1)
    topologies: list[str] = Field(min_length=1)
    scenarios: list[str] = Field(min_length=1)
    bgp: Bgp = Bgp()
    sampling: Sampling = Sampling()
    sweeps: list[Sweep] = []
    primary: Primary | None = None
    speed: Speed | None = None
    benchmark: Benchmark | None = None

    @model_validator(mode="before")
    @classmethod
    def _benchmark(cls, data):
        """A benchmark gives its variants, a speed rule against its baseline,
        and profiles of the router fed until rest without paths read, unless the file sets them."""
        if not isinstance(data, dict) or not data.get("benchmark"):
            return data
        b = Benchmark.model_validate(data["benchmark"])
        data = dict(data)
        if not data.get("variants"):
            data["variants"] = b.variants()
        if not data.get("speed"):  # also where a form sends none
            data["speed"] = {"baseline": b.baseline, "margin_pct": 5}
        data["sampling"] = {"profile_s": 300, "profile_routers": 1, "paths": False} | dict(data.get("sampling") or {})
        return data

    def record_of(self, variant: str) -> str | None:
        """In a benchmark, the recording variant whose runs feed this variant."""
        mine = next((v for v in self.variants if v.name == variant), None)
        if not self.benchmark or not mine or mine.records:
            return None
        same = lambda v: v.model_dump(exclude={"name", "ref", "records"}) == mine.model_dump(exclude={"name", "ref", "records"})  # noqa: E731
        return next((v.name for v in self.variants if v.records and same(v)), None)
    # Each scenario runs on the topology of its own name only, e.g. the
    # counterexamples of the simulator, instead of on every topology.
    paired: bool = False

    def sampling_of(self, variant: str) -> Sampling:
        """How the runs of a variant sample: at its own interval, if it has one."""
        interval = next((v.interval for v in self.variants if v.name == variant and v.interval), None)
        return self.sampling.model_copy(update={"interval": interval}) if interval else self.sampling

    def quiet_s(self, variant: str | None = None) -> float:
        """Seconds without a change that count as rest: stable_s, and with an
        MRAI one and a half MRAI. A router holds back what it learned for up
        to one MRAI, so the network moves on in waves about an MRAI apart, a
        little more with the time to process and sample them."""
        sampling = self.sampling_of(variant) if variant else self.sampling
        return max(sampling.stable_s, 1.5 * self.bgp.mrai)

    def digits(self) -> int:
        """Decimals that the finest sampling of the experiment can show."""
        return max(self.sampling_of(v.name).digits() for v in self.variants)

    def combinations(self) -> list[tuple[str, str]]:
        """The topologies and cases that run: every topology with every case,
        or, paired, each case with the topology of its scenario's name."""
        from . import scenario

        cases = self.cases()
        return [(t, c) for t in self.topologies for c in cases if not self.paired or scenario.split_case(c)[0] == t]

    def cases_of(self, topology: str) -> list[str]:
        """The cases that run on a topology: all, or paired, those of its name."""
        return [c for t, c in self.combinations() if t == topology]

    def cases(self) -> list[str]:
        """The scenarios as they run: one without sweeps once, one with sweeps
        once for every value of each, the other parameters as it gives them."""
        from . import scenario

        out = []
        for s in self.scenarios:
            mine = [w for w in self.sweeps if w.scenario == s]
            out += [scenario.case_name(s, w.param, v) for w in mine for v in w.values] if mine else [s]
        return out

    def sweep_of(self, case: str) -> Sweep | None:
        """The sweep a case belongs to, if any."""
        from . import scenario

        base, param, _ = scenario.split_case(case)
        return next((w for w in self.sweeps if w.scenario == base and w.param == param), None)

    def scenario_of(self, case: str):
        """The scenario of a case, from the files of the lab, with the value of its sweep."""
        from . import scenario

        base, param, value = scenario.split_case(case)
        sc = scenario.load(base)
        return scenario.with_param(sc, param, value, case) if param else sc

    @model_validator(mode="after")
    def check_names(self):
        for kind, names in [("variant", [v.name for v in self.variants]), ("topology", self.topologies), ("scenario", self.scenarios)]:
            if len(set(names)) != len(names):
                raise ValueError(f"duplicate {kind} names: {names}")
        swept = [(w.scenario, w.param) for w in self.sweeps]
        if len(set(swept)) != len(swept):
            raise ValueError("every parameter of a scenario only in one sweep")
        if p := self.primary:
            from .analysis import METRICS

            names = [v.name for v in self.variants]
            if p.baseline not in names or any(v not in names or v == p.baseline for v in p.variants) or not p.compared(names):
                raise ValueError(f"the primary comparison needs a baseline and other variants of {', '.join(names)}")
            if p.metric not in METRICS:
                raise ValueError(f"the primary comparison needs a metric of the lab, not {p.metric}")
        if s := self.speed:
            from .analysis import METRICS

            if unknown := [m for m in [s.metric, *s.guards] if m not in METRICS]:
                raise ValueError(f"the speed rule needs metrics of the lab, not {', '.join(unknown)}")
            groups: dict[str, list] = {}
            for v in self.variants:
                groups.setdefault(repr(sorted(v.model_dump(exclude={"name", "ref"}).items())), []).append(v)
            compared = [g for g in groups.values() if any(v.ref != s.baseline for v in g)]
            if not compared:
                raise ValueError("the speed rule compares commits: it needs variants that differ in their ref only")
            for g in compared:
                if sum(v.ref == s.baseline for v in g) < 2:
                    raise ValueError(f"the speed rule needs the baseline {s.baseline} twice beside {', '.join(v.name for v in g if v.ref != s.baseline)}: "
                                     f"the second is its A/A variant, which tells timing and drift")
            # Exact paired tests reach a level of at most 1 - 2 / 2^n: enough runs for every comparison at its corrected level.
            cells = sum(v.ref != s.baseline for g in compared for v in g) * sum(len(self.cases_of(t)) for t in self.topologies)
            if 2 / 2 ** self.runs > 0.05 / cells:
                need = next(n for n in range(2, 40) if 2 / 2 ** n <= 0.05 / cells)
                raise ValueError(f"the speed rule makes {cells} comparisons, which need {need} runs, not {self.runs}")
        return self

    def check_files(self) -> None:
        """Checks that the referenced topologies and scenarios exist, and
        that a primary comparison can reach significance. Results keep the
        experiment they ran, these checks hold for new ones."""
        from . import scenario, topology

        if self.primary:
            # A test that cannot reach 5 % after Holm confirms nothing: the smallest p of the exact
            # Wilcoxon test, 2 / 2**runs, against the first Holm threshold over the cells of a variant.
            cells = len(list(self.combinations()))
            smallest = 2 / 2 ** self.runs if self.runs > 1 else 1.0
            if smallest >= 0.05 / max(cells, 1):
                raise ValueError(f"the primary comparison cannot be significant: with {self.runs} runs the smallest p is "
                                 f"{smallest or 1:.3g}, Holm over {cells} cells needs below {0.05 / max(cells, 1):.3g}. More runs or fewer cells")
        if missing := set(self.topologies) - set(topology.names()):
            raise ValueError(f"unknown topologies: {sorted(missing)}")
        if missing := set(self.scenarios) - set(scenario.names()):
            raise ValueError(f"unknown scenarios: {sorted(missing)}")
        for w in self.sweeps:
            if w.scenario not in self.scenarios:
                raise ValueError(f"a sweep sets {w.scenario}, which the experiment does not run")
            if w.param not in scenario.load(w.scenario).params:
                raise ValueError(f"{w.scenario} does not offer {w.param} for sweeps. Mark it in the scenario editor")
            for v in w.values:  # every value must make valid steps
                try:
                    self.scenario_of(scenario.case_name(w.scenario, w.param, v))
                except ValueError as error:
                    raise ValueError(f"{w.param} = {v:g} in {w.scenario}: {str(error).splitlines()[-1].strip()}") from None
        for t in self.topologies:
            data = topology.load(t, shared=True)
            if self.benchmark and self.benchmark.router != "busiest" and self.benchmark.router not in data["routers"]:
                raise ValueError(f"the benchmark's router {self.benchmark.router} is not in {t}: busiest, or a router of every topology")
            for v in self.variants:
                try:
                    v.modes_of(data["routers"])
                except ValueError:
                    raise ValueError(f"{v.name} runs {v.label()} on the routers a topology marks, but {t} marks none. "
                                     "Mark them in its editor, under OBGP in hybrids.") from None
        if self.paired:
            alone = [t for t in self.topologies if t not in self.scenarios] + [s for s in self.scenarios if s not in self.topologies]
            if alone:
                raise ValueError(f"Paired, every topology needs the scenario of its name and the other way round: {', '.join(alone)}")
        self.check_targets()
        self.check_capacity()

    def check_capacity(self) -> None:
        """Checks that every topology fits into the experiment's own cluster on any
        host: its routers with the tables its scenarios fill, as cluster.fit counts them."""
        from . import cluster, topology

        for t in self.topologies:
            routers = topology.load(t, shared=True)["routers"]
            if (need := cluster.memory_need(self, routers)) > self.cluster.memory_mb:
                raise ValueError(f"{t} has {len(routers)} routers, which need about {need:,.0f} MB with their tables. "
                                 f"The cluster of the experiment has {self.cluster.memory_mb:,} MiB. "
                                 "Give it more memory, or import fewer routers.")

    def check_targets(self) -> None:
        """Checks that every step finds its routers and links on every topology, in every run,
        so that a result does not fail hours after its start."""
        from . import scenario, topology

        problems = []
        for s in self.scenarios:
            graceful = any(step.kind == "restart" and step.args.graceful for step in scenario.each_step(scenario.load(s).steps))
            if graceful and not self.bgp.graceful_restart:
                problems.append(f"{s} restarts gracefully, which needs graceful restart in the BGP settings")
        real = [s for s in self.scenarios if any(step.kind in ("announce_real", "replay", "announce_rib") for step in scenario.each_step(scenario.load(s).steps))]
        for t in self.topologies:
            data = topology.load(t, shared=True)
            if real and not (data["source"] or "").startswith("caida/"):
                problems.append(f"{real[0]} announces real prefixes, which needs a topology imported from CAIDA, not {t}")
            network = scenario.Network(data["routers"], data["roles"])
            for s in (self.scenarios if not self.paired else [x for x in self.scenarios if x == t]):
                steps = scenario.load(s).steps
                problems += feed_problems(s, t, steps, network, self.variants)
                for index in range(1, self.runs + 1):
                    for step, target in scenario.preview_targets(steps, network, self.seed, index).items():
                        if "error" in target:
                            number = ".".join(str(int(p) + 1) for p in step.split("."))  # as the editor counts
                            problems.append(f"{s} on {t}, step {number}: {target['error']}")
                    if problems:
                        break
        if problems:
            raise ValueError("; ".join(dict.fromkeys(problems)))

    def runs_total(self, skip=()) -> int:
        """The runs of a result, without those on the topologies in skip: those a host is too small for."""
        per = sum(1 if v.records else self.runs for v in self.variants)  # a benchmark records once
        return per * sum(t not in skip for t, _ in self.combinations())

    @classmethod
    def load(cls, path: Path) -> "Experiment":
        """The experiment of a file, checked against its topologies and
        scenarios. Checking resolves every step of every run, so a checked
        experiment is kept until the file, a topology or a scenario changes."""
        key = (str(Path(path).resolve()), Path(path).stat().st_mtime_ns, _inputs_stamp())
        if (hit := _checked.get(key[0])) and hit[0] == key:
            return hit[1]
        experiment = cls.model_validate(load_yaml(Path(path).read_text()))
        experiment.check_files()
        _checked[key[0]] = (key, experiment)
        return experiment

    def to_yaml(self) -> str:
        """The experiment file, compact and without default values."""
        value = lambda v: "[" + ", ".join(_scalar(x) for x in v) + "]" if isinstance(v, list) else _scalar(v)  # noqa: E731
        flow = lambda d: "{" + ", ".join(f"{k}: {value(v)}" for k, v in d.items()) + "}"
        lines = [f"name: {self.name}"]
        if self.description:
            lines.append(f"description: {_scalar(self.description)}")
        lines.append(f"runs: {self.runs}")
        if self.seed != type(self).model_fields["seed"].default:
            lines.append(f"seed: {self.seed}")
        for key in ("cluster", "bgp", "sampling"):
            if values := getattr(self, key).model_dump(exclude_defaults=True):
                lines.append(f"{key}: {flow(values)}")
        if self.benchmark:  # its variants follow from it
            b = self.benchmark.model_dump(exclude_defaults=True)
            lines.append(f"benchmark: {flow(b)}")
        else:
            lines.append("variants:")
            lines += [f"  - {flow(v.model_dump(exclude_defaults=True))}" for v in self.variants]
        lines.append(f"topologies: [{', '.join(self.topologies)}]")
        if self.paired:
            lines.append("paired: true")
        lines.append("scenarios:")
        lines += [f"  - {s}" for s in self.scenarios]
        if self.sweeps:
            lines.append("sweeps:")
            lines += [f"  - {{scenario: {w.scenario}, param: {w.param}, values: [{', '.join(f'{v:g}' for v in w.values)}]}}" for w in self.sweeps]
        if self.primary:
            lines.append(f"primary: {flow({k: ('[' + ', '.join(v) + ']' if isinstance(v, list) else v) for k, v in self.primary.model_dump(exclude_defaults=True).items()})}")
        if self.speed:
            s = self.speed.model_dump(exclude_defaults=True) | {"baseline": self.speed.baseline, "margin_pct": self.speed.margin_pct}
            lines.append(f"speed: {flow(s)}")
        return "\n".join(lines) + "\n"


def _scalar(value) -> str:
    if isinstance(value, dict):
        return "{" + ", ".join(f"{k}: {_scalar(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(_scalar(v) for v in value) + "]"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return yaml.safe_dump(value, default_style=None, width=1000).removesuffix("\n...\n").strip()
    return str(value)


def community_ok(text) -> bool:
    """A community the lab's routers act on: no-export, no-advertise, or
    two numbers below 65536, 0:AS asks not to pass a route to that AS."""
    return isinstance(text, str) and (text in ("no-export", "no-advertise") or bool(
        re.fullmatch(r"\d{1,5}:\d{1,5}", text) and all(int(x) < 65536 for x in text.split(":"))))


def path_ok(name: str) -> bool:
    return bool(NAME.fullmatch(name))


def path(name: str) -> Path:
    return file_of(DIRECTORY, name)


def names() -> list[str]:
    return names_in(DIRECTORY)


PAPER = "ifip-networking-2026"  # the paper's runs: the experiment, its scenarios and topologies stay as they are


def paper_owns(kind: str, name: str) -> bool:
    """Whether a file belongs to the paper's runs: its experiment, or one of its scenarios or topologies."""
    if kind == "experiment":
        return name == PAPER
    paper = Experiment.load(path(PAPER))
    return name in (paper.scenarios if kind == "scenario" else paper.topologies if kind == "topology" else [])


def keep_paper(kind: str, name: str) -> None:
    """Refuses to write or delete a file of the paper's runs, from any page, agent or command."""
    if paper_owns(kind, name):
        raise ValueError(f"{name} belongs to the paper's runs, which stay as they are.")


def save(experiment: Experiment) -> None:
    """Writes an experiment, unless its file already says the same: saved
    unchanged, a file of the repository stays as it is written there."""
    experiment.check_files()
    p = path(experiment.name)
    if p.exists():
        try:
            if Experiment.model_validate(yaml.safe_load(p.read_text())) == experiment:
                return
        except (ValueError, yaml.YAMLError):
            pass  # a broken file is written anew
    p.write_text(experiment.to_yaml())


def write_atomic(path: Path, text: str) -> None:
    """Replaces a file atomically, also when several threads write it.
    The file is readable by its owner only, as mkstemp makes it."""
    with tempfile.NamedTemporaryFile("w", dir=path.parent, prefix=f".{path.name}.", delete=False) as tmp:
        try:
            tmp.write(text)
        except BaseException:
            tmp.close()
            os.unlink(tmp.name)
            raise
    try:
        os.replace(tmp.name, path)
    except BaseException:
        os.unlink(tmp.name)
        raise


def download_once(url: str, path: Path, limit: int, timeout: float = 120) -> Path:
    """The file at path, downloaded from url unless it is there already.
    A download larger than limit bytes or broken off leaves no file."""
    if path.exists():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_suffix(".part")
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response, open(part, "wb") as f:
            size = 0
            while chunk := response.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    raise ValueError(f"{url} is larger than the {limit:,} bytes expected")
                f.write(chunk)
        part.replace(path)
    finally:
        part.unlink(missing_ok=True)
    return path


def feed_problems(name: str, topology: str, steps: list, network, variants: list | None = None) -> list[str]:
    """What keeps the feeds of a scenario from running on a topology: one feed
    at most, alone in its scenario, the recording it plays has to exist, and
    the variants have to be of the recorded variant's mode and settings."""
    from . import results, scenario

    feeds = [st for st in scenario.each_step(steps) if st.kind == "feed"]
    if not feeds:
        return []
    if len(feeds) > 1 or len(steps) > 1 and any(st.kind not in ("feed", "wait") for st in steps):
        return [f"{name}: a feed runs the router alone, so its scenario has one feed and waits at most"]
    f = feeds[0].args
    target = network.busiest()[0] if f.router == "busiest" else f.router
    result, variant, scenario_, index = f.source.split("/")
    dataset = results.Dataset.find(result)
    path = dataset and dataset.path / topology / variant / scenario_ / index / f"updates-{target}.mrt.gz"
    if not path or not path.exists():
        return [f"{name} on {topology} feeds {target} from {f.source}, which has no recording of it: "
                f"run that result with sampling.record_routers"]
    # The recording's input was shaped by the recorded mode's own answers: it feeds that mode only, fair to none else.
    recorded = next((v for v in dataset.experiment.variants if v.name == variant), None) if dataset.experiment else None
    settings = lambda v: v.model_dump(exclude={"name", "ref", "interval"})  # noqa: E731
    if recorded and variants and (other := [v.name for v in variants if settings(v) != settings(recorded)]):
        return [f"{name} feeds the recording of {variant}, which only variants of its mode and settings may get, not {', '.join(other)}"]
    return []
