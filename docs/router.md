# Router

gobgpd with OBGP. Without `GOBGP_OPERA_ENABLED` it is plain GoBGP.

```bash
go build -o . ./cmd/gobgpd ./cmd/gobgp
GOBGP_OPERA_ENABLED=true ./gobgpd -f gobgpd.conf
```

Configuration and CLI are [GoBGP's](sources/getting-started.md). The code is in
[`opera.go`](../internal/pkg/table/opera.go), each decision in [DESIGN.md](../DESIGN.md).

## Settings

| Variable | Sets | Default | Other | The paper's |
|---|---|---|---|---|
| `GOBGP_OPERA_PRUNING` | how pruned paths come back | `refresh` | `soft`, `hard`, `off` | `hard` |
| `GOBGP_OPERA_REFRESH_S` | seconds between refreshes to one neighbor, `0` for `1` | `1` | up to `3600` | |
| `GOBGP_OPERA_REFRESH_DELAY_S` | seconds each refresh request waits at least | `0` | up to `3600` | |
| `GOBGP_OPERA_IBGP` | how iBGP paths are admitted | `native` | `filter` | `filter` |
| `GOBGP_OPERA_AS_SET` | the order inside an `AS_SET` | `canonical` | `received` | `received` |
| `GOBGP_OPERA_CONFED` | confederation hops in the order | `count` | `ignore` | `ignore` |
| `GOBGP_OPERA_RS` | what a route server does | `transparent` | `admit` | `admit` |
| `GOBGP_OPERA_EXPORT` | tables for the export | `one` | `neighbor` | `one` |
| `GOBGP_OPERA_ENHANCED_REFRESH` | Enhanced Route Refresh (RFC 7313) offered | `on` | `off` | `off` |
| `GOBGP_OPERA_OWN` | a neighbor's own paths and those through its AS in its table per neighbor | `in` | `out` | |
| `GOBGP_OPERA_REFRESH_WAIT` | which set-aside paths wait for a route refresh under refresh pruning | `all` | `suspect` | |

A variable unset or empty keeps its default. A value it does not accept stops gobgpd with an error that names the variable and
the values it accepts. At start gobgpd logs every setting in effect in one line.

## Modes

Lab and simulator name combinations of these settings as modes.

| Mode | Routers run |
|---|---|
| `bgp` | GoBGP's standard selection |
| `obgp-rp` | OBGP with the defaults, refresh pruning |
| `obgp-sp`, `obgp-hp`, `obgp-np` | the same with soft, hard or no pruning |
| `obgp-rs`, `obgp-ro` | refresh pruning that waits only for paths that may be stale, `-ro` also with a neighbor's own paths out of its table, for the lab's comparison |
| `obgp-so` | soft pruning with a neighbor's own paths out of its table |
| `obgp-rp-pn`, `obgp-rs-pn`, `obgp-ro-pn`, `obgp-so-pn`, `obgp-sp-pn`, `obgp-hp-pn`, `obgp-np-pn` | the same with a table per eBGP neighbor, forwarding per ingress |
| `obgp-paper` | every setting as in the IFIP Networking 2026 paper, one table |
| `bgp-pn` | NS-BGP: BGP with a table per eBGP neighbor, forwarding per ingress |
| `hybrid-…`, `random-…` | one of these on some routers, BGP on the others |

In an experiment a table per neighbor is a flag: `{mode: obgp-rp, per_neighbor: true}` is `obgp-rp-pn`,
`{mode: bgp, per_neighbor: true}` is `bgp-pn`. The simulator takes `-per-neighbor`, and `bgp-pn` as a mode.

## Limitations

Every OBGP mode:

- **Order:** which paths are admitted depends on the order they arrive in.
- **Local Preference:** it chooses only among admitted paths.
- **Tags on the way:** the export path can carry a tag the best path has not. A table per neighbor (`-pn`) loses
  fewer routes.
- **Loops on the way:** forwarding can loop until routes come to rest, BGP too. The simulator finds it in fewer
  networks than with BGP in most families, see [DESIGN.md](../DESIGN.md#refresh-pruning).
- **GoBGP's tests:** four server tests fail by design, as they count candidate paths.

Some modes:

- **One export path** (one table): a neighbor that may not get it gets none. With `-pn` it gets the worst path it
  may get.
- **Gao-Rexford** (one table): paths rank by length, not by class, so a router can lose routes for its providers.
  With `-pn` fewer, see [DESIGN.md](../DESIGN.md#a-table-per-neighbor).
- **Forwarding per ingress** (`-pn`): it needs a FIB per table and tunnels inside an AS, which gobgpd does not
  install, see [DESIGN.md](../DESIGN.md#a-table-per-neighbor).
- **Confederations:** gobgpd compares no IGP costs, so OBGP loses a route in rare cases.

Per feature and policy, and where the pruning modes differ: [DESIGN.md](../DESIGN.md#what-the-router-supports).
