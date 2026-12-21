"""Archiving a result, a search of the simulator or a model check: frozen in a compact form, with a manifest that tells
what it is and lets anyone check every file, packed as one archive for
Zenodo (see zenodo.py) and fetched back from there.

Archived, a result keeps its samples as samples.csv.xz, about 40 % smaller
than the gzip the lab writes, each run on its own so that the lab still
reads one run at a time. The caches series.json, analysis.json and
profiles.json go: the lab computes them again from the samples and the
profiles. Nothing measured is lost.
"""

import gzip
import hashlib
import json
import lzma
import shutil
import tarfile
import tempfile
import threading
from datetime import UTC, datetime
from pathlib import Path

from . import results
from .config import write_atomic
from .results import MANIFEST, ZENODO, Dataset

CACHES = ("series.json", "analysis.json", "profiles.json")
OUTSIDE = (*CACHES, MANIFEST, ZENODO)  # files that are not part of what is archived
# Archives under way in this process, or failed, by result: runs done, runs in all, the error.
ARCHIVING: dict[str, dict] = {}
_lock = threading.Lock()


def archives() -> Path:
    """Packed results on their way to Zenodo, and from it."""
    path = results.PRIVATE.parent / "archives"
    path.mkdir(parents=True, exist_ok=True)
    return path


def compact(folder: Path) -> int:
    """The samples of one run as xz instead of gzip, checked byte for byte
    before the gzip goes. The bytes saved."""
    gz, xz = folder / "samples.csv.gz", folder / "samples.csv.xz"
    if not gz.exists():
        return 0  # xz already, from an archive that stopped on the way
    size = gz.stat().st_size
    raw = gzip.decompress(gz.read_bytes())
    packed = lzma.compress(raw, preset=9 | lzma.PRESET_EXTREME)
    if lzma.decompress(packed) != raw:
        raise ValueError(f"{gz} did not survive xz")
    xz.write_bytes(packed)
    gz.unlink()
    return size - len(packed)


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def start(dataset: Dataset) -> None:
    """Archives a result in the background, see freeze. ARCHIVING tells how far it is.
    Refuses a result that cannot be archived or is being archived."""
    ready(dataset)
    with _lock:
        if (now := ARCHIVING.get(dataset.name)) and not now["error"]:
            raise ValueError(f"{dataset.name} is being archived")
        ARCHIVING[dataset.name] = progress = {"done": 0, "total": 0, "error": None}

    def work():
        try:
            freeze(dataset, progress)
            ARCHIVING.pop(dataset.name, None)
        except Exception as e:  # shown on the result's page, which offers to archive it again
            progress["error"] = str(e) or type(e).__name__

    threading.Thread(target=work, name=f"archive {dataset.name}", daemon=True).start()


def ready(dataset: Dataset) -> None:
    """Raises why a result cannot be archived, if it cannot."""
    if dataset.state != "private":
        raise ValueError(f"{dataset.name} is {dataset.state}: only a private result is archived")
    if dataset.status.get("state") != "finished" or dataset.meta.get("imported"):
        raise ValueError(f"{dataset.name} is not finished: only a finished result is archived")
    if problem := dataset.busy():
        raise ValueError(problem)


def forget_host(folder: Path) -> None:
    """Drops the host name that results before December recorded: an archive is published."""
    path = folder / "dataset.json"
    meta = json.loads(path.read_text())
    if meta.get("host", {}).pop("hostname", None) is not None:
        write_atomic(path, json.dumps(meta, indent=2))


def freeze(dataset: Dataset, progress: dict | None = None) -> dict:
    """Archives a finished private result: compact samples, no caches, a
    manifest of what it is and the digest of every file. Returns the manifest.
    Counts the runs it compacted in progress."""
    from . import analysis, problems

    if progress is None:  # start checked it already, and would count itself as busy
        ready(dataset)
        progress = {}
    summary = analysis.summary(dataset)  # before the caches go, from the samples as they are
    verdict = problems.verdict(dataset)
    runs = [k for k in dataset.keys() if dataset.is_done(k)]
    progress.update(done=0, total=len(runs))
    saved = 0
    for k in runs:
        saved += compact(dataset.path / k.path)
        progress["done"] += 1
    for cache in CACHES:
        for f in dataset.path.rglob(cache):
            f.unlink(missing_ok=True)
    forget_host(dataset.path)
    dataset.meta.get("host", {}).pop("hostname", None)
    manifest = {
        "name": dataset.name,
        "archived": datetime.now(UTC).isoformat(timespec="seconds"),
        "experiment": dataset.experiment.model_dump(mode="json"),
        "commits": dataset.meta.get("commits"),
        "metrics_version": analysis.VERSION,
        "verdict": verdict,
        "summary": summary,
        "files": files(dataset.path),
        "bytes_saved": saved,
    }
    manifest["bytes"] = sum(f["bytes"] for f in manifest["files"].values())
    write_atomic(dataset.path / MANIFEST, json.dumps(manifest, indent=1))
    return manifest


def files(folder: Path) -> dict:
    return {str(f.relative_to(folder)): {"bytes": f.stat().st_size, "sha256": digest(f)}
            for f in sorted(folder.rglob("*")) if f.is_file() and f.name not in OUTSIDE}


def unfreeze(dataset: Dataset) -> None:
    """Makes an archived result private again, as long as it is not on Zenodo. Its samples stay xz."""
    if dataset.state != "archived":
        raise ValueError(f"{dataset.name} is not archived")
    if dataset.zenodo:
        raise ValueError(f"{dataset.name} is on Zenodo and stays archived")
    (dataset.path / MANIFEST).unlink()


def check(folder: Path) -> list[str]:
    """The files of an archived result that differ from its manifest, are missing or were added."""
    manifest = json.loads((folder / MANIFEST).read_text())
    out = []
    for name, f in manifest["files"].items():
        path = folder / name
        if not path.exists():
            out.append(f"{name} is missing")
        elif path.stat().st_size != f["bytes"] or digest(path) != f["sha256"]:
            out.append(f"{name} changed")
    out += [f"{name} was added" for name in files(folder).keys() - manifest["files"].keys()]
    return out


def pack(dataset: Dataset) -> Path:
    """The archived result as one tar file, its files already compressed, for an upload."""
    if dataset.state != "archived":
        raise ValueError(f"{dataset.name} is not archived")
    out = archives() / f"{dataset.name}.tar"
    with tarfile.open(out, "w") as tar:
        # The manifest goes in, the caches the lab made again since and the Zenodo record do not.
        tar.add(dataset.path, arcname=dataset.name,
                filter=lambda m: None if Path(m.name).name in (*CACHES, ZENODO) else m)
    return out


def index() -> list[dict]:
    """The archived results on Zenodo the repository lists, which the lab offers to fetch."""
    try:
        return json.loads(results.INDEX.read_text())
    except (OSError, ValueError):
        return []


def entry(dataset: Dataset) -> dict | None:
    """The line of the index for an archived result, once Zenodo published it."""
    z = dataset.zenodo
    if not z.get("doi"):
        return None
    return {"name": dataset.name, "doi": z["doi"], "use": z["use"], "record": z["id"],
            "file": z["file"], "bytes": z["bytes"], "sha256": z["sha256"]}


def fetch(line: dict) -> Dataset:
    """An archived result of the index from Zenodo: the archive checked against the
    index, every file against the manifest, then placed beside the other results."""
    from . import zenodo

    name = line["name"]
    if Dataset.find(name) or (results.PRIVATE / name).exists():
        raise ValueError(f"{name} is in this lab already")
    with tempfile.TemporaryDirectory(dir=archives()) as tmp:
        tar = Path(tmp) / line["file"]
        zenodo.download(line, tar)
        with tarfile.open(tar) as t:
            if {m.name.split("/", 1)[0] for m in t.getmembers()} != {name}:
                raise ValueError(f"{line['file']} does not hold {name} alone")
            t.extractall(tmp, filter="data")
        folder = Path(tmp) / name
        if not (folder / MANIFEST).exists():
            raise ValueError(f"{name} on Zenodo has no manifest")
        if problems := check(folder):
            raise ValueError(f"{name} on Zenodo does not match its manifest: {', '.join(problems[:3])}")
        results.PRIVATE.mkdir(parents=True, exist_ok=True)
        shutil.move(folder, results.PRIVATE / name)
    dataset = Dataset(results.PRIVATE / name)
    dataset.set_zenodo({"id": line["record"], "use": line["use"], "doi": line["doi"], "file": line["file"],
                        "bytes": line["bytes"], "sha256": line["sha256"], "url": zenodo.record_url(line)})
    return dataset


# Searches of the simulator and model checks: archived as results are, frozen with a manifest,
# packed for Zenodo and fetched back, each kind kept where the lab keeps it.

KINDS = ("search", "check")


def _kind(kind: str):
    """The module that keeps a kind of item: its paths, its entry and whether it ended."""
    from . import simulation, tla
    if kind not in KINDS:
        raise ValueError(f"No kind {kind}: search or check.")
    return simulation if kind == "search" else tla


def item_files(kind: str, item_id: str) -> dict[str, Path]:
    """What an archive of the item holds, by its name in the archive."""
    return _kind(kind).archived_files(item_id)


def item_state(kind: str, item_id: str) -> str:
    return "archived" if _kind(kind).manifest_path(item_id).exists() else "private"


def item_zenodo(kind: str, item_id: str) -> dict:
    try:
        return json.loads(_kind(kind).zenodo_path(item_id).read_text())
    except (OSError, ValueError):
        return {}


def freeze_item(kind: str, item_id: str) -> dict:
    """Archives a search or model check that is done: a manifest of what it is and the digest of every file."""
    module = _kind(kind)
    entry = module.archive_summary(item_id)  # LookupError for none, ValueError while it runs
    if item_state(kind, item_id) == "archived":
        raise ValueError(f"{kind.capitalize()} {item_id} is archived already.")
    manifest = {"kind": kind, "name": item_id, "archived": datetime.now(UTC).isoformat(timespec="seconds"),
                "summary": entry, "files": {name: {"bytes": p.stat().st_size, "sha256": digest(p)}
                                            for name, p in sorted(item_files(kind, item_id).items())}}
    manifest["bytes"] = sum(f["bytes"] for f in manifest["files"].values())
    write_atomic(module.manifest_path(item_id), json.dumps(manifest, indent=1))
    return manifest


def unfreeze_item(kind: str, item_id: str) -> None:
    """Private again, as long as it is not on Zenodo."""
    if item_state(kind, item_id) != "archived":
        raise ValueError(f"{kind.capitalize()} {item_id} is not archived.")
    if item_zenodo(kind, item_id):
        raise ValueError(f"{kind.capitalize()} {item_id} is on Zenodo and stays archived.")
    _kind(kind).manifest_path(item_id).unlink()


def _check_files(folder: Path, manifest: dict) -> list[str]:
    out = []
    for name, f in manifest["files"].items():
        path = folder / name
        if not path.is_file():
            out.append(f"{name} is missing")
        elif path.stat().st_size != f["bytes"] or digest(path) != f["sha256"]:
            out.append(f"{name} changed")
    held = {str(p.relative_to(folder)) for p in folder.rglob("*") if p.is_file() and p.name != MANIFEST}
    return out + [f"{name} was added" for name in sorted(held - manifest["files"].keys())]


def check_item(kind: str, item_id: str) -> list[str]:
    """The files of an archived item that differ from its manifest or are missing."""
    manifest = json.loads(_kind(kind).manifest_path(item_id).read_text())
    files = item_files(kind, item_id)
    out = []
    for name, f in manifest["files"].items():
        path = files.get(name)
        if not path or not path.is_file():
            out.append(f"{name} is missing")
        elif path.stat().st_size != f["bytes"] or digest(path) != f["sha256"]:
            out.append(f"{name} changed")
    return out + [f"{name} was added" for name in sorted(files.keys() - manifest["files"].keys())]


def pack_item(kind: str, item_id: str) -> Path:
    """The archived item as one tar file, its manifest beside its files, for an upload."""
    if item_state(kind, item_id) != "archived":
        raise ValueError(f"{kind.capitalize()} {item_id} is not archived.")
    if problems := check_item(kind, item_id):
        raise ValueError(f"{kind.capitalize()} {item_id} no longer matches its manifest: {', '.join(problems[:3])}")
    top = f"{kind}-{item_id}"
    out = archives() / f"{top}.tar"
    with tarfile.open(out, "w") as tar:
        for name, path in sorted(item_files(kind, item_id).items()):
            tar.add(path, arcname=f"{top}/{name}")
        tar.add(_kind(kind).manifest_path(item_id), arcname=f"{top}/{MANIFEST}")
    return out


def item_entry(kind: str, item_id: str) -> dict | None:
    """The line of the index for an archived item, once Zenodo published it."""
    z = item_zenodo(kind, item_id)
    if not z.get("doi"):
        return None
    return {"kind": kind, "name": item_id, "doi": z["doi"], "use": z["use"], "record": z["id"],
            "file": z["file"], "bytes": z["bytes"], "sha256": z["sha256"]}


def items_index(kind: str) -> list[dict]:
    """The archived items of a kind on Zenodo the repository lists. Lines without a kind are results."""
    return [line for line in index() if line.get("kind", "result") == kind]


def zenodo_item(kind: str, item_id: str, use: str = "", confirm: str = "") -> dict:
    """Uploads an archived item as a draft to Zenodo, confirmed by typing "upload to sandbox" or "upload to zenodo",
    or, after one, asks Zenodo whether it was published and keeps its DOI. The record it keeps."""
    from . import zenodo

    module = _kind(kind)
    if item_state(kind, item_id) != "archived":
        raise ValueError(f"{kind.capitalize()} {item_id} is not archived.")
    if (z := item_zenodo(kind, item_id)) and not z.get("doi"):
        found = zenodo.status(z["id"], z["use"])
        if not found["doi"] or not found["submitted"]:
            raise ValueError("Zenodo has not published it yet: complete and publish the draft there, then fetch the DOI.")
        z = {**z, **{k: found[k] for k in ("doi", "url") if found.get(k)}}
    elif not z:
        if confirm.strip().lower() != {"sandbox": "upload to sandbox", "real": "upload to zenodo"}.get(use):
            raise ValueError("Not uploaded: the confirmation did not match.")
        tar = pack_item(kind, item_id)
        title, description, keywords = module.archive_title(item_id)
        try:
            z = zenodo.draft(tar, title, description, keywords, use)
        finally:
            tar.unlink(missing_ok=True)  # Zenodo has it, or it is packed again
    else:
        return z
    write_atomic(module.zenodo_path(item_id), json.dumps(z, indent=2))
    return z


def fetch_item(line: dict) -> str:
    """An archived search or model check of the index from Zenodo: the archive checked against the index,
    every file against the manifest, then placed where the lab keeps its kind. Its id."""
    from . import zenodo

    kind, item_id = line["kind"], line["name"]
    module, top = _kind(kind), f"{kind}-{item_id}"
    if module.exists(item_id):
        raise ValueError(f"{kind.capitalize()} {item_id} is in this lab already.")
    with tempfile.TemporaryDirectory(dir=archives()) as tmp:
        tar = Path(tmp) / line["file"]
        zenodo.download(line, tar)
        with tarfile.open(tar) as t:
            if {m.name.split("/", 1)[0] for m in t.getmembers()} != {top}:
                raise ValueError(f"{line['file']} does not hold {top} alone")
            t.extractall(tmp, filter="data")
        folder = Path(tmp) / top
        if not (folder / MANIFEST).is_file():
            raise ValueError(f"{top} on Zenodo has no manifest")
        manifest = json.loads((folder / MANIFEST).read_text())
        if manifest.get("kind") != kind or manifest.get("name") != item_id:
            raise ValueError(f"{top} on Zenodo holds another item")
        if problems := _check_files(folder, manifest):
            raise ValueError(f"{top} on Zenodo does not match its manifest: {', '.join(problems[:3])}")
        module.place_archived(item_id, folder)
    write_atomic(module.zenodo_path(item_id), json.dumps(
        {"id": line["record"], "use": line["use"], "doi": line["doi"], "file": line["file"], "bytes": line["bytes"],
         "sha256": line["sha256"], "url": zenodo.record_url(line)}, indent=2))
    return item_id
