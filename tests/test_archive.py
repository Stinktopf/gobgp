import gzip
import hashlib
import io
import json
import lzma
import shutil
import tarfile

import pytest

from lab import analysis, archive
from lab.results import Dataset


def finished(lab_files, name="r"):
    """A finished private result of one run, with gzip samples and caches."""
    from lab import results
    path = results.PRIVATE / name
    run = path / "t" / "v" / "s" / "1"
    run.mkdir(parents=True)
    (run / "samples.csv.gz").write_bytes(gzip.compress(CSV))
    (run / "run.json").write_text("{}")
    (run / "series.json").write_text("{}")
    (path / "analysis.json").write_text("{}")
    (path / "dataset.json").write_text(json.dumps({"commits": {"v": "abc"}, "host": {"hostname": "box", "cpus": 8}}))
    d = Dataset(path)
    d.__class__ = type("D", (Dataset,), {"status": {"state": "finished"}, "experiment": type("E", (), {"model_dump": lambda self, mode=None: {"name": "e"}})(),
                                          "keys": lambda self: [type("K", (), {"path": "t/v/s/1"})()], "is_done": lambda self, k: True})
    return d


CSV = b"t,router,destinations\n0.0,a,1\n1.0,a,2\n" * 50


def test_an_archived_result_keeps_every_sample_in_xz_with_a_manifest_and_stays_as_it_is(lab_files, monkeypatch):
    monkeypatch.setattr(analysis, "summary", lambda d: [{"variant": "v"}])
    monkeypatch.setattr("lab.problems.verdict", lambda d: {"passed": True})
    d = finished(lab_files)
    assert d.state == "private" and d.kept() is None
    m = archive.freeze(d)
    run = d.path / "t/v/s/1"
    assert d.state == "archived" and not (run / "samples.csv.gz").exists() and lzma.decompress((run / "samples.csv.xz").read_bytes()) == CSV
    assert not (run / "series.json").exists() and not (d.path / "analysis.json").exists()
    assert m["commits"] == {"v": "abc"} and "t/v/s/1/samples.csv.xz" in m["files"] and archive.check(d.path) == []
    assert json.loads((d.path / "dataset.json").read_text())["host"] == {"cpus": 8}  # published without the host's name
    (d.path / "analysis.json").write_text("{}")  # a cache the lab makes again is no change
    assert archive.check(d.path) == []
    with pytest.raises(ValueError, match="Unarchive"):
        d.update(verdict="changed")
    with pytest.raises(ValueError, match="Unarchive"):
        d.delete()
    with pytest.raises(ValueError, match="only a private result"):
        archive.freeze(d)
    (run / "run.json").write_text('{"changed": 1}')
    (run / "extra").write_text("")
    assert archive.check(d.path) == ["t/v/s/1/run.json changed", "t/v/s/1/extra was added"]
    (run / "run.json").write_text("{}")
    (run / "extra").unlink()
    archive.unfreeze(d)
    assert d.state == "private" and d.kept() is None
    archive.freeze(d)  # again, with the samples xz already
    d.set_zenodo({"id": 7})
    with pytest.raises(ValueError, match="stays archived"):
        archive.unfreeze(d)
    assert "on Zenodo" in d.kept()


def test_the_lab_fetches_an_archived_result_of_the_index_checked_against_the_index_and_its_manifest(lab_files, monkeypatch):
    from lab import results, zenodo
    monkeypatch.setattr(analysis, "summary", lambda d: [])
    monkeypatch.setattr("lab.problems.verdict", lambda d: {"passed": True})
    d = finished(lab_files)
    archive.freeze(d)
    tar = archive.pack(d)
    blob = tar.read_bytes()
    line = {"name": "r", "doi": "10.5281/zenodo.7", "use": "real", "record": 7, "file": "r.tar", "bytes": len(blob), "sha256": archive.digest(tar)}
    d.set_zenodo({"id": 7, "use": "real", "doi": line["doi"], "file": "r.tar", "bytes": len(blob), "sha256": line["sha256"]})
    assert archive.entry(d) == line
    results.INDEX.parent.mkdir(parents=True, exist_ok=True)
    results.INDEX.write_text(json.dumps([line]))
    assert archive.index() == [line]
    with pytest.raises(ValueError, match="in this lab already"):
        archive.fetch(line)
    shutil.rmtree(d.path)
    asked = []
    monkeypatch.setattr(zenodo, "download", lambda line, to: asked.append(line["record"]) or to.write_bytes(blob))
    got = archive.fetch(line)
    assert asked == [7] and got.state == "archived" and got.zenodo["doi"] == line["doi"] and archive.check(got.path) == []
    assert got.zenodo["url"] == "https://zenodo.org/records/7"
    shutil.rmtree(got.path)
    monkeypatch.setattr(zenodo, "download", lambda line, to: to.write_bytes(changed(blob)))  # a sample changed on the way
    with pytest.raises(ValueError, match="does not match its manifest"):
        archive.fetch(line)
    assert results.Dataset.find("r") is None


def changed(blob: bytes) -> bytes:
    """The same archive with one sample changed."""
    src, out = io.BytesIO(blob), io.BytesIO()
    with tarfile.open(fileobj=src) as old, tarfile.open(fileobj=out, mode="w") as new:
        for m in old.getmembers():
            data = old.extractfile(m).read() if m.isfile() else None
            if m.name.endswith("samples.csv.xz"):
                data = lzma.compress(b"t,router,destinations\n0.0,a,9\n")
                m.size = len(data)
            new.addfile(m, io.BytesIO(data) if data is not None else None)
    return out.getvalue()


def test_zenodo_downloads_only_what_the_index_names(tmp_path, monkeypatch):
    from lab import zenodo
    line = {"name": "r", "use": "real", "record": 7, "file": "r.tar", "bytes": 3, "sha256": hashlib.sha256(b"tar").hexdigest()}
    urls = []

    class Answer:
        def __init__(self, body):
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def raise_for_status(self):
            pass

        def iter_content(self, n):
            yield self.body
    monkeypatch.setattr(zenodo.requests, "get", lambda url, stream, timeout: urls.append(url) or Answer(body))
    body = b"tar"
    zenodo.download(line, tmp_path / "a")
    assert urls == ["https://zenodo.org/api/records/7/files/r.tar/content"] and (tmp_path / "a").read_bytes() == b"tar"
    body = b"tan"
    with pytest.raises(ValueError, match="differs from the index"):
        zenodo.download(line, tmp_path / "b")
    with pytest.raises(ValueError, match="no file name"):
        zenodo.download({**line, "file": "../x"}, tmp_path / "c")
    with pytest.raises(ValueError, match="sandbox or real"):
        zenodo.download({**line, "use": "elsewhere"}, tmp_path / "d")


def test_the_lab_reads_the_samples_of_an_archived_run(tmp_path):
    from lab.results import RunKey
    key = RunKey("t", "v", "s", 1)
    folder = tmp_path / key.path
    folder.mkdir(parents=True)
    (folder / "samples.csv.xz").write_bytes(lzma.compress(b"t,router,destinations\n0.5,a,3\n"))
    d = object.__new__(Dataset)
    d.path = tmp_path
    assert d.samples(key) == [{"t": 0.5, "router": "a", "destinations": 3.0}]


def test_zenodo_tokens_are_kept_private_never_shown_and_one_of_them_is_used(tmp_path, monkeypatch):
    import stat

    from lab import config, zenodo
    monkeypatch.setattr(config, "SETTINGS", tmp_path)
    zenodo.save({"sandbox": "s3cret"})
    assert stat.S_IMODE((tmp_path / "zenodo.json").stat().st_mode) == 0o600
    assert zenodo.state() == {"sandbox": True, "real": False} and "s3cret" not in str(zenodo.state())
    sent = []

    class Answer:
        def __init__(self, data):
            self.data = data

        def raise_for_status(self):
            pass

        def json(self):
            return self.data
    monkeypatch.setattr(zenodo.requests, "post", lambda url, json, headers, timeout: sent.append(("post", url, headers)) or
                        Answer({"id": 7, "links": {"bucket": "https://b/7", "html": "https://sandbox.zenodo.org/deposit/7"}}))
    monkeypatch.setattr(zenodo.requests, "put", lambda url, headers, timeout, data=None, json=None: sent.append(("put", url, json)) or Answer({}))
    tar = tmp_path / "r.tar"
    tar.write_bytes(b"tar")
    out = zenodo.draft(tar, "R", "about R", ["BGP"], "sandbox")
    assert out == {"id": 7, "url": "https://sandbox.zenodo.org/deposit/7", "use": "sandbox", "file": "r.tar", "bytes": 3,
                   "sha256": hashlib.sha256(b"tar").hexdigest()}
    assert sent[0][1] == "https://sandbox.zenodo.org/api/deposit/depositions" and sent[0][2] == {"Authorization": "Bearer s3cret"}
    assert sent[1][1] == "https://b/7/r.tar" and sent[2][2]["metadata"]["upload_type"] == "dataset"
    with pytest.raises(ValueError, match="No Zenodo token for real"):
        zenodo.draft(tar, "R", "", [], "real")


def test_an_archive_runs_in_the_background_once_per_result_counts_its_runs_and_goes_on_after_a_stop(lab_files, monkeypatch):
    import threading
    monkeypatch.setattr(analysis, "summary", lambda d: [])
    monkeypatch.setattr("lab.problems.verdict", lambda d: {"passed": True})
    d = finished(lab_files)
    run = d.path / "t/v/s/1"
    (run / "samples.csv.xz").write_bytes(lzma.compress(CSV))  # an archive that stopped after this run
    (run / "samples.csv.gz").unlink()
    gate, compacting = threading.Event(), threading.Event()
    real = archive.compact
    monkeypatch.setattr(archive, "compact", lambda folder: (compacting.set(), gate.wait(5), real(folder))[2])
    archive.start(d)
    assert compacting.wait(5)
    assert archive.ARCHIVING["r"] == {"done": 0, "total": 1, "error": None}
    with pytest.raises(ValueError, match="being archived"):
        archive.start(d)
    assert d.busy() == "It is being archived."
    gate.set()
    for t in threading.enumerate():
        if t.name == "archive r":
            t.join(5)
    assert "r" not in archive.ARCHIVING and d.state == "archived" and archive.check(d.path) == []


def test_a_failed_archive_tells_why_and_can_start_again(lab_files, monkeypatch):
    import threading
    monkeypatch.setattr(analysis, "summary", lambda d: (_ for _ in ()).throw(OSError("disk full")))
    monkeypatch.setattr("lab.problems.verdict", lambda d: {"passed": True})
    d = finished(lab_files)
    archive.start(d)
    for t in threading.enumerate():
        if t.name == "archive r":
            t.join(5)
    assert archive.ARCHIVING["r"]["error"] == "disk full" and d.state == "private" and d.busy() is None
    monkeypatch.setattr(analysis, "summary", lambda d: [])
    archive.start(d)
    for t in threading.enumerate():
        if t.name == "archive r":
            t.join(5)
    assert "r" not in archive.ARCHIVING and d.state == "archived"


def test_the_result_page_shows_how_far_an_archive_is_and_why_it_failed(client, monkeypatch):
    monkeypatch.setitem(archive.ARCHIVING, "ifip-networking-2026", {"done": 120, "total": 400, "error": None})
    page = client.get("/results/ifip-networking-2026").text
    assert "Archiving, 120 of 400 runs" in page and 'hx-get="/results/ifip-networking-2026/partials/header"' in page
    monkeypatch.setitem(archive.ARCHIVING, "ifip-networking-2026", {"done": 3, "total": 400, "error": "disk full"})
    page = client.get("/results/ifip-networking-2026").text
    assert "Archiving, " not in page and 'hx-get="/results/ifip-networking-2026/partials/header"' not in page


# Searches of the simulator and model checks

def _search(found: int = 2) -> str:
    from lab import simulation
    entry = {**simulation._new(3, 3, "", False, "agent", state="done"), "findings": [], "finished": "2026-12-21T10:00:00+00:00"}
    simulation._write(entry)
    return entry["id"]


def _check() -> str:
    from lab import tla
    check_id = tla.start({"MC.tla": "---- MODULE MC ----\n====\n", "cfg/a.cfg": "SPECIFICATION Spec\n"})
    tla._update(check_id, state="done", results={"cfg/a.cfg": {"verdict": "ok", "states": 3}}, finished="2026-12-21T10:00:00+00:00")
    from lab.results import queue_file
    queue_file().write_text("[]")
    (tla.folder() / check_id / "meta").mkdir()
    (tla.folder() / check_id / "meta" / "states.fp").write_text("x")  # TLC's states: never archived
    return check_id


@pytest.mark.parametrize("kind", ["search", "check"])
def test_a_search_or_model_check_is_archived_packed_and_fetched_back_as_a_result_is(lab_files, monkeypatch, kind):
    from lab import simulation, tla, zenodo
    module = simulation if kind == "search" else tla
    item_id = _search() if kind == "search" else _check()
    with pytest.raises(ValueError, match="not archived"):
        archive.pack_item(kind, item_id)
    manifest = archive.freeze_item(kind, item_id)
    assert archive.item_state(kind, item_id) == "archived" and manifest["kind"] == kind
    assert not any(name.startswith("meta/") for name in manifest["files"])
    with pytest.raises(ValueError, match="archived"):
        module.delete(item_id)
    with pytest.raises(ValueError, match="archived already"):
        archive.freeze_item(kind, item_id)
    listed = simulation.searches() if kind == "search" else tla.checks()
    assert [x["id"] for x in listed] == [item_id] and listed[0]["archived"]  # the manifest beside it is no item of its own

    drafted = []
    monkeypatch.setattr(zenodo, "draft", lambda tar, title, description, keywords, use: drafted.append(tar.read_bytes()) or
                        {"id": 7, "url": "https://sandbox/7", "use": use, "file": tar.name, "bytes": tar.stat().st_size, "sha256": archive.digest(tar)})
    with pytest.raises(ValueError, match="confirmation"):
        archive.zenodo_item(kind, item_id, "sandbox", "yes")
    z = archive.zenodo_item(kind, item_id, "sandbox", "upload to sandbox")
    with pytest.raises(ValueError, match="on Zenodo"):
        archive.unfreeze_item(kind, item_id)
    monkeypatch.setattr(zenodo, "status", lambda d, use: {"doi": "10.5072/zenodo.7", "submitted": True, "url": "https://sandbox/records/7"})
    archive.zenodo_item(kind, item_id)
    line = archive.item_entry(kind, item_id)
    assert line["kind"] == kind and line["doi"] == "10.5072/zenodo.7" and z["file"] == f"{kind}-{item_id}.tar"

    # Another lab fetches it from the index, every file checked.
    blob = drafted[0]
    import shutil
    if kind == "search":
        for p in simulation.folder().glob(f"{item_id}*"):
            p.unlink()
    else:
        shutil.rmtree(tla.folder() / item_id)
    monkeypatch.setattr(zenodo, "download", lambda line, to: to.write_bytes(blob))
    assert archive.fetch_item(line) == item_id
    assert archive.item_state(kind, item_id) == "archived" and archive.check_item(kind, item_id) == []
    with pytest.raises(ValueError, match="already"):
        archive.fetch_item(line)


def test_an_archived_check_does_not_resume_and_an_unarchived_one_is_deleted(lab_files):
    from lab import tla
    check_id = _check()
    archive.freeze_item("check", check_id)
    with pytest.raises(ValueError, match="archived"):
        tla.resume(check_id, hours=8)
    archive.unfreeze_item("check", check_id)
    assert tla.delete(check_id)["deleted"]


def test_only_a_search_that_is_done_is_archived_and_results_keep_their_own_index_lines(lab_files):
    from lab import results, simulation
    entry = simulation._new(3, 3, "", False, None, state="queued")
    simulation._write(entry)
    with pytest.raises(ValueError, match="queued"):
        archive.freeze_item("search", entry["id"])
    results.INDEX.parent.mkdir(parents=True, exist_ok=True)
    results.INDEX.write_text(json.dumps([{"name": "r1"}, {"kind": "search", "name": "1"}, {"kind": "check", "name": "2"}]))
    assert [x["name"] for x in archive.items_index("result")] == ["r1"] and [x["name"] for x in archive.items_index("check")] == ["2"]


def test_the_pages_archive_a_search_and_a_check(client, lab_files):
    search_id, check_id = _search(), _check()
    assert "Archive" in client.get("/simulation", params={"search": search_id}).text
    client.post(f"/simulation/{search_id}/archive", follow_redirects=False)
    client.post(f"/model-checks/{check_id}/archive", follow_redirects=False)
    assert archive.item_state("search", search_id) == archive.item_state("check", check_id) == "archived"
    page = client.get(f"/model-checks/{check_id}").text
    assert "Upload to Zenodo" in page and "become public" in page and "Delete the model check?" not in page
    client.post(f"/simulation/{search_id}/unarchive", follow_redirects=False)
    assert archive.item_state("search", search_id) == "private"
