# Setup

Run setup as in the [README](../README.md#lab). The lab needs a Linux host with Docker. Setup asks for
resources, HTTPS and a password, then prints the address of the web UI.

## Scripts

All in `scripts/`.

| Action | Command |
|---|---|
| Install or repair | `./setup.sh` |
| Install as a guest on a shared server, without sudo | `./setup.sh --no-sudo` |
| Change settings or reset the password | `./reconfigure.sh` |
| Start | `./start.sh` |
| Stop cluster and web UI | `./stop.sh` |
| Update, restart only the web UI, keep the cluster | `./update.sh` |
| Switch to a branch on GitHub | `./update.sh --branch [name]` |
| Command line, e.g. `ls` or `summary <result>` | `./lab.sh ls` |
| Remove the runtime, keep results | `./teardown.sh` |
| Undo what setup installed | `./uninstall.sh` |

- **Results:** teardown and uninstall keep them, the simulator's searches and the stars and notes too. `teardown --purge` deletes private results, `uninstall --purge` also the searches, stars and notes.
- **Uninstall and Docker:** uninstall keeps Docker, your membership in its group and the packages setup installed, as others on the host may use them. `uninstall --docker` removes them after a question, only in an interactive run.
- **Files:** the lab's files are readable by its user only. The routers' controllers are reached through a socket in `~/.config/obgp-lab/proxy`.
- **Watchdog:** a crontab line restarts the web UI after a reboot or crash. Stop and teardown keep it off until Start.
- **Restarts:** a result cut short by a shutdown, a restart of Docker or a lost cluster goes on by itself and
  plays the cut run again, once the host has run 15 minutes and Docker 5. The lab then starts only its own cluster.
- **Failed for the host:** a result ends as failed, with a notification, when its cluster is lost a second time,
  when the cluster does not come back after 3 starts, or at a limit of the host. It is not restarted.
- **Docker:** when Docker does not run steadily within 30 minutes, the lab pauses the queue.
- **Clean cluster:** after every result the lab removes its routers. Where the Kubernetes API does not answer or
  routers of another run stay, it deletes its own minikube profile and creates it anew, and results and other containers stay.
- **Pause:** the running result ends its current run, then waits. A host can be restarted then without
  losing a run.
- **Idle and GPU:** the cluster stops after 30 idle minutes by default, and new jobs wake it. Queued
  experiments wait until others have left the GPUs idle for the time set in the cluster card, 0 turns it off.

## Host size

- **Threads:** the experiments plan half a thread per router, as BGP that oscillates keeps every router busy.
  The lab admits at most the routers per thread set in Settings, 4 by default, and leaves the host 4 threads
  and 4 GiB.
- **CPUs:** each result binds the cluster to as many CPUs as its experiment names, whole cores of the
  highest NUMA node that has enough, its memory too where the node holds it. Others on the host keep
  the rest. gobgpd runs below the controller that samples it.
- **Memory:** some 100 MiB per router, a limit of 4 GiB per router, more with full tables.
- **Deploy:** above 32 routers the routers start in batches of 32 and learn their neighbors' addresses in waves.
  Routers use no DNS and no Service. `bgp.procs` sets the threads that run Go code in each gobgpd, `internet-scale`
  sets 2.
- **Host limits:** a deploy or run ends when the Kubernetes API does not answer for 3 minutes or the node's connection
  tracking passes 60 %, since a full one makes the host drop packets. Its result ends as failed. During a deploy
  the lab writes the node's load every 30 s to `diagnosis/` in the result, and on an API loss, also during a run,
  the logs of the API server, etcd and kubelet.
- **Neighbor table:** the kernel keeps one ARP table for all containers of the host, 1,024 entries by default.
  Each router holds an entry per BGP neighbor: `core-64` needs about 2,000, `core-128` about 4,600. A full table
  drops packets, also those of the Kubernetes API. Setup raises the limits to 8,192, 32,768 and 65,536 in
  `/etc/sysctl.d/90-obgp-lab-neigh.conf` and never lowers one. With `--no-sudo` it prints the commands for an
  administrator. A deploy that would fill the table ends its result before the first pod.

| Experiments | Routers, at most | Threads | Memory, at least |
|---|---|---|---|
| `lab-*`, `semantics-*` | 28 | 14 | |
| `behaviour-*`, `ifip-networking-2026` | 50 | 25 | |
| `internet-scale`, `performance-scale` | 128 | 128 | 256 GiB |
| `internet-dfz` | 32, with full tables | 64 | 460 GiB |

A smaller host skips the topologies that do not fit. The Internet experiments set the least they
need, so that they run only where they measure right.

## Remote access

- **HTTPS:** the server's host name and the printed port. The certificate is self-signed. Settings
  offers it for download: trusted once, the browser stops warning.
- **HTTP:** binds to localhost. Forward the printed port, here 8443, then open <http://localhost:8443>.

```bash
ssh -N -L 8443:127.0.0.1:8443 USER@SERVER
```

## Windows with WSL

Docker Desktop must run with WSL integration on. So that WSL gives freed memory back, run this in
PowerShell once, then restart Docker Desktop.

```powershell
Set-Content -Path "$env:USERPROFILE\.wslconfig" -Value "[experimental]`r`nautoMemoryReclaim=gradual"
wsl --shutdown
```

## Archiving results

A result is in one of three states. **Private** results are only in this lab, which may still change them.
**Archived** results are frozen for Zenodo. **Legacy** is the paper's result `ifip-networking-2026`, in git
under `results/public`, and no other result gets that state.

- **Archive:** freezes a finished private result in the background, its page counts the runs. Its samples are
  packed as xz and the caches go. An archive that stopped goes on where it left off.
  `manifest.json` lists its experiment, commits, metric version, summary, verdict and the SHA-256 of every
  file. An archived result neither runs on nor can be deleted. Until it is on Zenodo it can be made private again.
- **Zenodo:** an upload makes a draft with the result as one archive, which you complete and publish there.
  The tokens of sandbox.zenodo.org and zenodo.org need the scopes `deposit:write` and `deposit:actions` and go
  into the settings under Zenodo.
- **Index:** `results/archived.json` lists the archived results on Zenodo. Every lab lists those it does not
  hold and can fetch one, checked against the index and its manifest, without a token.
- **Searches and model checks:** a search or model check that is done is archived the same way, on its page.
  Its manifest lists what it searched or checked, how it ended and the SHA-256 of every file. A model check takes
  its specification and configurations with it, TLC's states stay out. Archived, neither is deleted nor resumed.
  Their lines in the index carry `"kind": "search"` or `"kind": "check"`, and the Simulation and Model pages fetch them.
