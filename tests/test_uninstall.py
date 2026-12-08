from types import SimpleNamespace

import pytest

from lab import uninstall


@pytest.fixture
def installation(tmp_path):
    root, settings, base = (tmp_path / name for name in ("repo", "settings", "installation"))
    for path in (root, settings, base / "bin"):
        path.mkdir(parents=True)
    return root, settings, base


def no_sudo(command):
    pytest.fail(f"unexpected privileged command: {command}")


def test_cleanup_only_removes_recorded_files_and_keeps_unrelated(installation):
    root, settings, base = installation
    tool = base / "bin/minikube"
    tool.write_text("installed binary")
    guest = base / "no-sudo"
    guest.write_text("Setup never uses sudo for this installation.\n")
    uninstall.record(base, f"file {guest}")
    unrelated = base / "bin/unrelated"
    unrelated.write_text("keep")
    (settings / "host.yaml").write_text("configuration")
    (settings / "user-notes").write_text("keep")
    uninstall.record(base, f"file {tool}")
    uninstall.record(base, f"file {unrelated}")
    kept = uninstall.cleanup(root, settings, base, no_sudo)
    assert not tool.exists() and not guest.exists() and not (settings / "host.yaml").exists()
    assert unrelated.read_text() == "keep" and (settings / "user-notes").read_text() == "keep"
    assert kept


def test_modified_tool_and_inventory_are_kept(installation):
    root, settings, base = installation
    tool = base / "bin/uv"
    tool.write_text("original")
    uninstall.record(base, f"file {tool}")
    uninstall.record(base, f"sha256 {uninstall.digest(tool)} {tool}")
    tool.write_text("user replacement")
    kept = uninstall.cleanup(root, settings, base, no_sudo)
    assert kept and tool.read_text() == "user replacement"
    assert (base / "installed.txt").exists()


def test_cleanup_is_repeatable_and_never_removes_preexisting_environment(installation):
    root, settings, base = installation
    (root / ".venv").mkdir()
    for _ in range(2):
        assert uninstall.cleanup(root, settings, base, no_sudo) == []
    assert (root / ".venv").is_dir()


def test_other_checkout_blocks_cleanup(installation, tmp_path):
    root, _, base = installation
    other = tmp_path / "other/.venv"
    other.mkdir(parents=True)
    uninstall.record(base, f"dir {other}")
    with pytest.raises(RuntimeError, match="Another checkout"):
        uninstall.preflight(root, base)


def test_other_docker_containers_keep_host_changes(installation, monkeypatch):
    _, _, base = installation
    monkeypatch.setattr(uninstall.shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(uninstall, "output", lambda _: "unrelated-container")
    kept = []
    uninstall.undo_host(["package docker.io 1.0", "inotify-before 128 65536"], base, no_sudo, kept)
    assert kept == ["host changes (other Docker containers exist)"]


def test_changed_packages_and_unrecorded_dependents_are_kept(monkeypatch):
    def run(command, **kwargs):
        return SimpleNamespace(returncode=0, stdout="install ok installed\n2.0\n")
    monkeypatch.setattr(uninstall.subprocess, "run", run)
    kept = []
    uninstall.remove_packages([("curl", "1.0")], no_sudo, kept)
    assert "changed since setup" in kept[0]
    monkeypatch.setattr(uninstall, "output", lambda _: "Remv curl [2.0]\nRemv unrelated [1.0]")
    kept = []
    uninstall.remove_packages([("curl", "2.0")], no_sudo, kept)
    assert "APT would change other packages" in kept[0]


def test_only_recorded_unchanged_packages_are_removed(monkeypatch):
    monkeypatch.setattr(uninstall.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0, stdout="install ok installed\n1.0\n"))
    monkeypatch.setattr(uninstall, "output", lambda _: "Purg curl [1.0]")
    commands, kept = [], []
    uninstall.remove_packages([("curl", "1.0")], commands.append, kept)
    assert commands == [["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "purge", "--no-auto-remove", "-y", "curl"]]
    assert not kept


def test_service_configuration_is_restored_only_when_unchanged(installation, monkeypatch):
    _, _, base = installation
    target = base / "service.conf"
    monkeypatch.setattr(uninstall, "SYSTEMD", target)
    target.write_text("original")
    uninstall.before_service_change(base)
    target.write_text("lab configuration")
    uninstall.record(base, f"sha256 {uninstall.digest(target)} {target}")
    commands, kept = [], []
    uninstall.undo_service(uninstall.inventory(base), base, commands.append, kept)
    assert commands[0] == ["cp", "--", str(base / "systemd.before"), str(target)]
    assert (base / "systemd.before").read_text() == "original"
    target.write_text("administrator changed it")
    uninstall.undo_service(uninstall.inventory(base), base, no_sudo, kept)
    assert "changed since setup" in kept[0]


def test_repeat_uninstall_after_environment_removal(tmp_path, monkeypatch):
    from pathlib import Path
    root = tmp_path / "repo"
    (root / "lab").mkdir(parents=True)
    private = root / "results/private"
    private.mkdir(parents=True)
    (private / "result").write_text("result")
    public = root / "results/public"
    public.mkdir()
    (public / "result").write_text("public")
    monkeypatch.setattr(uninstall, "__file__", str(root / "lab/uninstall.py"))
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("MINIKUBE_HOME", str(tmp_path / "minikube"))
    monkeypatch.setattr(uninstall.sys, "argv", ["uninstall"])
    assert uninstall.main() == 0
    assert uninstall.main() == 0
    assert (private / "result").read_text() == "result"
    monkeypatch.setattr(uninstall.sys, "argv", ["uninstall", "--purge"])
    assert uninstall.main() == 0
    assert uninstall.main() == 0
    assert not private.exists() and (public / "result").read_text() == "public"


def test_symlink_tool_directory_blocks_cleanup(installation, tmp_path):
    root, _, base = installation
    (base / "bin").rmdir()
    (base / "bin").symlink_to(tmp_path)
    with pytest.raises(RuntimeError, match="symlink"):
        uninstall.preflight(root, base)


def test_only_the_recorded_watchdog_lines_leave_the_crontab(installation, own_crontab):
    from lab import service

    root, settings, base = installation
    own_crontab.write_text("@daily mine\n")
    service.install_watchdog(root)
    service.install_watchdog(root.parent / "other-checkout")
    uninstall.record(base, f"crontab {root}")
    uninstall.cleanup(root, settings, base, no_sudo)
    lines = own_crontab.read_text().splitlines()
    assert lines[0] == "@daily mine" and len(lines) == 3 and all("other-checkout" in line for line in lines[1:])


def test_the_go_image_goes_by_the_labs_name_only_and_unless_in_use(installation, monkeypatch):
    root, settings, base = installation
    calls = []
    def run(command, **kw):
        calls.append(command)
        in_use = command[:3] == ["docker", "image", "rm"]
        return SimpleNamespace(returncode=1 if in_use else 0)
    monkeypatch.setattr(uninstall.shutil, "which", lambda tool: "/usr/bin/" + tool)
    monkeypatch.setattr(uninstall.subprocess, "run", run)
    uninstall.record(base, "docker-image golang:1.24")  # an older installation recorded the shared name: it stays
    uninstall.record(base, "docker-image obgp-lab/golang:1.24")
    kept = uninstall.cleanup(root, settings, base, no_sudo)
    assert [c[-1] for c in calls if c[:3] == ["docker", "image", "rm"]] == ["obgp-lab/golang:1.24"]
    assert "Docker image obgp-lab/golang:1.24 (still in use)" in kept


def test_images_of_others_keep_host_changes_but_the_labs_own_do_not(installation, monkeypatch):
    _, _, base = installation
    monkeypatch.setattr(uninstall.shutil, "which", lambda _: "/usr/bin/docker")
    images = ["gcr.io/k8s-minikube/kicbase:v0.0.48", "golang:1.24", "postgres:16"]
    monkeypatch.setattr(uninstall, "output", lambda command: "" if command[1] == "ps" else "\n".join(images))
    kept = []
    uninstall.undo_host(["package docker.io 1.0", "docker-image golang:1.24"], base, no_sudo, kept, docker=True)
    assert kept == ["host changes (other Docker images exist)"]
    images.pop()  # only the lab's: kicbase and the Go image it pulled
    monkeypatch.setattr(uninstall, "remove_packages", lambda packages, privileged, kept: kept.append("removed"))
    kept = []
    uninstall.undo_host(["package docker.io 1.0", "docker-image golang:1.24"], base, no_sudo, kept, docker=True)
    assert kept == ["removed"]


def test_docker_its_group_and_the_packages_stay_without_the_flag(installation, monkeypatch):
    _, _, base = installation
    monkeypatch.setattr(uninstall.shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(uninstall, "output", lambda command: "")
    monkeypatch.setattr(uninstall, "remove_packages", lambda packages, privileged, kept: kept.append("removed"))
    done, kept = [], []
    uninstall.undo_host(["package docker.io 1.0", "docker-group me", "docker-started 5"], base, done.append, kept)
    assert done == [] and kept == [uninstall.DOCKER_KEPT]


def test_the_docker_flag_never_runs_without_a_person(monkeypatch, capsys):
    from lab import lifecycle

    with pytest.raises(SystemExit):
        lifecycle.main(["uninstall", "--docker", "--non-interactive"])
    assert "never runs non-interactive" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        lifecycle.main(["teardown", "--docker"])


def test_every_settings_file_of_the_lab_is_known_and_searches_stay_unless_purged(installation):
    import re
    from pathlib import Path

    named = set()
    for source in Path(__file__).resolve().parents[1].joinpath("lab").rglob("*.py"):
        named |= set(re.findall(r'SETTINGS ?/ ?"([^"]+)"', source.read_text()))
    unknown = named - uninstall.SETTINGS_FILES - uninstall.SETTINGS_DIRS - uninstall.KEPT
    assert not unknown, f"uninstall does not know {sorted(unknown)}"
    root, settings, base = installation
    (settings / "tokens.json").write_text("[]")
    (settings / "analysing").mkdir()
    (settings / "simulation" / "searches").mkdir(parents=True)
    (settings / "marks.json").write_text("{}")
    assert uninstall.cleanup(root, settings, base, no_sudo) == []
    assert not (settings / "tokens.json").exists() and not (settings / "analysing").exists() and (settings / "simulation").exists()
    assert (settings / "marks.json").exists()
    assert uninstall.cleanup(root, settings, base, no_sudo, purge=True) == [] and not settings.exists()


def test_setup_s_neighbour_limits_are_restored_only_while_unchanged(installation, tmp_path, monkeypatch):
    _, _, base = installation
    proc = tmp_path / "proc"
    (proc / "net/ipv4/neigh/default").mkdir(parents=True)
    for name, value in (("gc_thresh1", 8192), ("gc_thresh2", 32768), ("gc_thresh3", 65536)):
        (proc / "net/ipv4/neigh/default" / name).write_text(f"{value}\n")
    conf = tmp_path / "90-obgp-lab-neigh.conf"
    conf.write_text("set by setup\n")
    monkeypatch.setattr(uninstall, "PROC", proc)
    sysctls = (("neigh", conf, "net.ipv4.neigh.default", ("gc_thresh1", "gc_thresh2", "gc_thresh3")),)
    monkeypatch.setattr(uninstall, "SYSCTLS", sysctls)
    monkeypatch.setattr(uninstall.shutil, "which", lambda _: None)
    lines = ["neigh-before 128 512 1024", "neigh-after 8192 32768 65536", f"sha256 {uninstall.digest(conf)} {conf}"]
    done, kept = [], []
    uninstall.undo_host(lines, base, done.append, kept)
    assert done == [["rm", "--", str(conf)], ["sysctl", "-w", "net.ipv4.neigh.default.gc_thresh1=128",
                    "net.ipv4.neigh.default.gc_thresh2=512", "net.ipv4.neigh.default.gc_thresh3=1024"]] and kept == []
    (proc / "net/ipv4/neigh/default/gc_thresh3").write_text("131072\n")
    done, kept = [], []
    uninstall.undo_host(lines, base, done.append, kept)
    assert done == [] and kept == ["neigh settings (changed or incomplete installation record)"]
