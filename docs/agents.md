# Agents

An agent operates the lab over MCP (`/mcp`) or HTTP (`/api/v1`), with a token from Settings › Agents.

| Scope | May |
|---|---|
| read | read status, results, single runs with their samples and loops on the way, CPU profiles and the speed verdict, the host's load by minute, logs, experiments, scenarios, topologies, the simulator's searches, model checks with their verdicts and TLC's output, and stars and notes, and get a download address |
| control | also change and delete experiments and scenarios, start, stop and resume results, pause and resume the queue and put a result before the running one, fetch archived results, searches and model checks, start and stop a simulator search, start, stop, resume, run again and delete a model check, let the simulator play a topology and scenario, star results, searches and cases and note, edit and delete notes, and update the lab |

The MCP server describes its tools itself. The simulator's searches are also over HTTP, under
`/api/v1/simulation/searches`.

A model check runs TLC on a TLA+ specification the agent sends with `start_model_check`. It waits in the queue as a search does, checks one configuration after another on the CPUs the lab may use, in the image `obgp-lab/java:21`, and keeps the files under the lab's settings on this host, never in a result or an archive. TLC counts as the lab's in the host load. TLC does not check deadlock. A configuration names the violation it expects in a line `\* expect: Inv violated`, or `\* expect: Temporal violated` for a temporal property. The lab names a check by the networks and modes of its configurations. A line `\* mode: obgp-rp`, else a name `topology-pruning-tables` with pruning `none`, `soft`, `hard` or `refresh` and tables `one` or `pn`, names a configuration's mode in the lab's terms. A line `\* network: name` names a network in `networks/name.json`, in the simulator's instance format with `names` for the routers as the specification numbers them: the Model checks area draws it with each group of configurations and above a counterexample, providers above customers and links with an `up` event dashed. A finding of the simulator becomes a check of its network in every order with `simulation_to_model`, or Check in every order on its page: the network fills `network.tla.in` and `network.cfg.in` of the newest check that brings them, with `${name}`, `${routers}`, `${origin}`, `${links}`, `${customers}`, `${new}`, `${gr}`, `${flaps}`, `${per_neighbor}` and `${pruning}` in TLA+ notation, once per mode of the finding the model has and its pair with the other table mode. BGP gets a module of its own where the specification brings `bgp.tla.in` and `bgp.cfg.in`, with `${prefs}`, the local preference per session as triples, and a configuration names the module TLC checks it with in a line `\* spec: BGPMC`. NS-BGP the model does not have. OBGP's templates get no local preference: it only picks the path a router forwards on among those admitted, so the messages are the same without it. A small topology of the lab becomes a check the same way with `topology_to_model`, or Check in the model on its page, its origin announcing once, in BGP and every mode of OBGP. The lab knows no constant of the specification. It refuses a network with more than 7 routers or with what a model of one prefix lacks, such as siblings, iBGP, a session setting other than local preference or a link that goes down, with the reason. The finding shows TLC's verdict per mode beside the simulator's, and the check links back to it. The network of a configuration becomes an experiment of the lab with `model_to_lab`, or Play in the lab on its page, every mode a variant: the lab checks its runs for the lab's properties, not for the specification's invariants. A result of a finding or of a configuration's network shows it in every tool, as the finding does, and a check shows the simulator and the lab per mode beside its verdicts. A counterexample plays on the simulator's map with GoBGP's decision code in TLC's order of messages, on its configuration's page or with `model_check_play`, if its configuration names the lab's mode in `\* mode: obgp-rp` and the variable of the messages in `\* deliveries: inbox`, a function from receiver to sender to a sequence of records with `t` (`ann`, `wd` or `rr`) and `p`, the path. The lab finds each delivery by the queue whose head a step removed, skips a route refresh request sent later in the model than in the simulator, and names the first step where the messages differ. A pause stops TLC at once, and its configuration runs again from the start on resume. A pause or a stop keeps the verdicts it has, and a resume goes on with the configurations left, with more hours for those out of time if asked. Run again starts a new check of the same files from the start. The Model checks area lists the checks, each with its verdicts, TLC's output and its files, and `status`, `model_check`, `model_check_log` and `model_check_file` tell the same over MCP.

Stars and notes are the lab's own, for everyone and without an author, the same whether a person or an agent
set them. They stay out of downloads and archived results.

## Approval

- **Default:** a control token asks first, and each change waits under Settings › Agents. A token made to act
  at once skips this, except for updates, deletions and changes beyond the budget.
- **Shown:** the runs and hours of an experiment, the file it saves, or the commits of an update.
- **Updates:** always wait, also with a token that acts at once. While a result runs or the cluster starts or stops, Approve is off and the update waits on.
  An approved update goes to the commit shown when the agent asked, and fails if GitHub moved since.
- **Deletions:** of experiments, scenarios and notes always wait.
- **Once:** an approved change runs once, and only while the token that asked for it is valid.
- **Budget:** queueing waits once the queue would run longer than agents may fill, 24 h by default.

## Claude Code

The settings show a token once, with this block for the terminal:

```bash
curl -fsSk https://LAB:8443/certificate -o ~/.obgp-lab.crt
echo 'export NODE_EXTRA_CA_CERTS=~/.obgp-lab.crt' >> ~/.bashrc
export NODE_EXTRA_CA_CERTS=~/.obgp-lab.crt
claude mcp add --transport http obgp-lab https://LAB:8443/mcp --header "Authorization: Bearer obgp_…"
```

- **Certificate:** self-signed, its SHA-256 fingerprint is in the settings.
- **Trust:** the block trusts it for every Node.js program of the user.

## Results on another machine

The tool `download` gives the address of a whole result or search, a token that only downloads and the
fingerprint of the certificate. The agent fetches it onto its own machine, for figures or the local web interface:

```bash
uv run lab pull URL --fingerprint FINGERPRINT < token-file
```

- **Token:** fetches results and searches only. Each `download` replaces the agent's previous one, and it goes with the agent's token.
- **Certificate:** pinned by the fingerprint.
- **Existing:** a result or search of the same name stays unless `--force`.

## What no agent can do

| An agent tries to | It gets |
|---|---|
| act without a valid token | 401 |
| use a download token for anything but a download | 403 |
| change anything with a read token | 403 |
| approve its own change | the sign-in page |
| change the paper's experiment or scenarios | a refusal with the reason |
| save an invalid experiment | the editor's refusal |
| delete a scenario in use | a refusal |
| fill the queue beyond its budget | a change that waits |
| run a change whose file changed since | a failed approval |
| run a change after its token was revoked or expired | a failed approval |
| update while a result runs or the cluster starts or stops | a change that waits, Approve off until then |

Each row is tested in [`tests/test_agent.py`](../tests/test_agent.py) or [`tests/test_remote.py`](../tests/test_remote.py).

- **Never:** settings, passwords, tokens, or deleting results.
- **Log:** every action, with the token's name.
- **Revoke:** a token stops at once.
- **Storage:** tokens only as hashes.
