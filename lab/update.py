"""Updates of the lab from GitHub: whether the branch it runs has new
commits there, and taking them, so that a server needs no shell for it.

An update only fast-forwards: local changes or commits GitHub does not have
stop it, nothing is overwritten. Results keep the commit they ran. When the
branch is gone on GitHub or its history was rewritten, or another branch is
wanted, a switch moves the lab to a branch on GitHub and keeps the old commit
as a backup branch.
"""

import os
import shutil
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path

from .config import ROOT


class UpdateError(Exception):
    pass


def git(*args: str, root: Path = ROOT, timeout: float = 60) -> str:
    try:
        out = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise UpdateError(f"git {args[0]}: {e}") from None
    if out.returncode:
        raise UpdateError((out.stderr or out.stdout).strip().splitlines()[-1] if (out.stderr or out.stdout).strip() else f"git {args[0]} failed")
    return out.stdout.strip()


def status(fetch: bool = True, root: Path = ROOT) -> dict:
    """The branch and commit the lab runs, and what GitHub has beyond it:
    new commits (behind), commits only here (ahead), local changes, the
    branches on GitHub, and whether a switch is the way out (resettable).
    blocking: the local changes an update or switch keeps, without the
    experiments and scenarios the editor saved as a commit has them."""
    out = {"branch": None, "commit": None, "date": None, "behind": 0, "ahead": 0, "new": [], "dirty": [], "blocking": [], "branches": [],
           "problem": None, "resettable": False, "checked": datetime.now() if fetch else None}  # without a fetch, nothing was checked
    try:
        branch = git("rev-parse", "--abbrev-ref", "HEAD", root=root)
        out.update(commit=git("rev-parse", "--short", "HEAD", root=root), date=git("log", "-1", "--format=%cs", root=root),
                   dirty=git("status", "--porcelain", "--untracked-files=no", root=root).splitlines())
        out["blocking"] = out["dirty"]
        remote = _remote(branch, root)
        if fetch:
            try:
                git("fetch", "--quiet", "--prune", remote, root=root, timeout=120)
                git("remote", "set-head", remote, "--auto", root=root, timeout=120)
            except UpdateError as e:
                return {**out, "problem": f"GitHub is not reachable: {e}"}
        out["branches"] = branches(remote, root)
        if branch == "HEAD":
            return {**out, "problem": "The lab runs a commit, not a branch.", "resettable": True}
        out["branch"] = branch
        upstream = f"{remote}/{branch}"
        try:
            git("rev-parse", "--verify", "--quiet", upstream, root=root)
        except UpdateError:
            if not fetch:  # never fetched yet: not known, not a problem
                return out
            return {**out, "problem": f"GitHub no longer has the branch {branch}.", "resettable": True}
        out["blocking"] = [line for line in out["dirty"] if not _same(line, ("HEAD", upstream), root)]
        out.update(behind=int(git("rev-list", "--count", f"HEAD..{upstream}", root=root)),
                   ahead=int(git("rev-list", "--count", f"{upstream}..HEAD", root=root)),
                   new=git("log", "--format=%h %s", "-n", "10", f"HEAD..{upstream}", root=root).splitlines())
        if out["ahead"] and out["behind"] and _was_published(upstream, root):
            out.update(problem=f"The history of {branch} on GitHub was rewritten.", resettable=True)
    except UpdateError as e:
        out["problem"] = str(e)
    return out


def branches(remote: str = "origin", root: Path = ROOT) -> list[dict]:
    """The branches on GitHub as of the last fetch, the default one first."""
    try:
        default = git("symbolic-ref", "--short", f"refs/remotes/{remote}/HEAD", root=root).removeprefix(f"{remote}/")
    except UpdateError:
        default = None
    found = []
    for line in git("for-each-ref", "--sort=-committerdate", "--format=%(refname:short)|%(objectname:short)|%(committerdate:short)|%(subject)",
                    f"refs/remotes/{remote}", root=root).splitlines():
        ref, commit, date, subject = line.split("|", 3)
        name = ref.removeprefix(f"{remote}/")
        if name not in ("HEAD", remote):
            found.append({"name": name, "commit": commit, "date": date, "subject": subject, "default": name == default,
                          "switch": _has_switch(f"{remote}/{name}", root)})
    return sorted(found, key=lambda b: not b["default"])


def _was_published(upstream: str, root: Path) -> bool:
    """Whether GitHub once had this commit on the branch: then a force push
    dropped it, and the commits ahead are not work done only here."""
    for seen in dict.fromkeys(git("log", "-g", "-n", "100", "--format=%H", upstream, root=root).splitlines()):
        try:
            git("merge-base", "--is-ancestor", "HEAD", seen, root=root)
            return True
        except UpdateError:
            continue
    return False


def _remote(branch: str, root: Path) -> str:
    try:
        return git("config", f"branch.{branch}.remote", root=root) or "origin"
    except UpdateError:
        return "origin"  # no upstream set: the clone's origin


EDITED = ("experiments/", "scenarios/")  # what the lab's editors write, in their own form


def _settle(s: dict, root: Path, target: str) -> None:
    """Puts back an experiment or scenario the lab's editor saved in its own
    form with the content it has in the commit, or in the commit target the
    lab moves to, which then brings it: key order, 1 for 1.0. Only a change
    of content stays a local change."""
    kept = []
    for line in s["dirty"]:
        if _same(line, ("HEAD", target), root):
            git("checkout", "--", line.split(maxsplit=1)[1], root=root)
            continue
        kept.append(line)
    s["dirty"] = kept


def _same(line: str, refs: tuple[str, ...], root: Path) -> bool:
    """Whether a changed file of git status is an experiment or scenario the
    lab's editor saved with the content one of these commits has."""
    import yaml

    code, name = line.split(maxsplit=1)  # the first line comes trimmed: no columns to count on
    if code != "M" or not name.startswith(EDITED) or not name.endswith(".yaml"):
        return False
    try:
        mine = yaml.safe_load((root / name).read_text())
        return any(mine == yaml.safe_load(theirs) for theirs in _contents(name, refs, root))
    except (OSError, UpdateError, yaml.YAMLError):
        return False


def _contents(name: str, refs: tuple[str, ...], root: Path) -> list[str]:
    """The file in each of these commits that has it."""
    found = []
    for ref in refs:
        try:
            found.append(git("show", f"{ref}:{name}", root=root))
        except UpdateError:
            pass
    return found


def _clean(s: dict) -> None:
    if s["dirty"]:
        raise UpdateError(f"The lab has local changes, in {', '.join(line.split(maxsplit=1)[-1] for line in s['dirty'][:3])}. "
                          "Commit or discard them on the server first.")


def target(branch: str = "", root: Path = ROOT) -> str:
    """The full commit an update, or a switch to the branch, would move the lab to now, after a fetch:
    a person approves exactly that one. UpdateError if there is none."""
    s = status(fetch=True, root=root)
    if s["problem"] and not s["resettable"]:
        raise UpdateError(s["problem"])
    remote = _remote(s["branch"] or "HEAD", root)
    branch = branch or s["branch"] or next((b["name"] for b in s["branches"] if b["default"]), None)
    if not branch:
        raise UpdateError("GitHub does not say which branch is its default.")
    try:
        return git("rev-parse", "--verify", "--quiet", f"{remote}/{branch}^{{commit}}", root=root)
    except UpdateError:
        raise UpdateError(f"GitHub has no branch {branch}.") from None


def _expected(ref: str, expect: str | None, root: Path) -> str:
    """The commit of ref, which must be expect if that is given."""
    commit = git("rev-parse", "--verify", f"{ref}^{{commit}}", root=root)
    if expect and commit != expect:
        raise UpdateError(f"{ref} moved on GitHub since the update was asked for. Ask again.")
    return commit


def update(root: Path = ROOT, sync: bool = True, allow_current: bool = False, expect: str | None = None) -> str:
    """Takes the new commits of the branch and the dependencies they need;
    returns the commit the lab is at then. With expect, exactly that commit,
    refused if the branch on GitHub is elsewhere. UpdateError says why not."""
    s = status(fetch=True, root=root)
    if s["problem"]:
        raise UpdateError(s["problem"] + (" Switch to a branch on GitHub to continue." if s["resettable"] else ""))
    upstream = f"{_remote(s['branch'], root)}/{s['branch']}"
    commit = _expected(upstream, expect, root)
    _settle(s, root, upstream)
    _clean(s)
    if s["ahead"]:
        raise UpdateError(f"The lab has {s['ahead']} commits GitHub does not have. Push them, or switch to a branch on GitHub.")
    if not s["behind"] and not allow_current:
        raise UpdateError("The lab is up to date.")
    git("merge", "--ff-only", commit, root=root)
    _sync(root, sync)
    return git("rev-parse", "--short", "HEAD", root=root)


def _has_switch(ref: str, root: Path) -> bool:
    """Whether the lab on that branch can switch branches itself, or needs the shell to come back."""
    try:
        return "def switch(" in git("show", f"{ref}:lab/update.py", root=root)
    except UpdateError:
        return False


def switch(branch: str | None = None, root: Path = ROOT, sync: bool = True, expect: str | None = None) -> str:
    """Moves the lab to a branch on GitHub, the default one without a name,
    only without local changes. With expect, only if the branch is at that commit. The old commit stays as a branch
    lab-backup-<commit>, results and settings are not in Git and stay.
    Returns the new commit."""
    s = status(fetch=True, root=root)
    if s["problem"] and not s["resettable"]:
        raise UpdateError(s["problem"])
    remote = _remote(s["branch"] or "HEAD", root)
    names = {b["name"]: b for b in s["branches"]}
    branch = branch or next((b["name"] for b in s["branches"] if b["default"]), None)
    if not branch:
        raise UpdateError("GitHub does not say which branch is its default.")
    if branch not in names:
        raise UpdateError(f"GitHub has no branch {branch}.")
    _expected(f"{remote}/{branch}", expect, root)
    _settle(s, root, f"{remote}/{branch}")
    _clean(s)
    old = git("rev-parse", "--short", "HEAD", root=root)
    git("branch", "--force", f"lab-backup-{old}", "HEAD", root=root)
    git("checkout", "--quiet", "-B", branch, "--track", f"{remote}/{branch}", root=root)
    _sync(root, sync)
    return git("rev-parse", "--short", "HEAD", root=root)


def _sync(root: Path, sync: bool) -> None:
    if sync and shutil.which("uv"):
        done = subprocess.run(["uv", "sync"], cwd=root, capture_output=True, text=True, timeout=600)
        if done.returncode:
            raise UpdateError(f"The code is updated, but uv sync failed: {done.stderr.strip().splitlines()[-1:]}")


def restart_later(lock=None, delay: float = 1.0) -> None:
    """Starts the web server again once the answer to the update is sent. lock, the claim on the cluster
    taken for the update, stays held until then: the queue starts no result on the new code before the
    server has it. exec closes it, or this when exec fails."""
    def go() -> None:
        try:
            restart()
        finally:
            if lock:
                lock.close()
    threading.Timer(delay, go).start()


def restart() -> None:
    """Starts the web server again, as it was started, in this process: it
    reads the new code. Workers of results run on in their own sessions."""
    os.execv(sys.executable, [sys.executable, "-m", "lab.cli", *sys.argv[1:]])
