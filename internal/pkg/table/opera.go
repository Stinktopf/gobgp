package table

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// Pruning is what OBGP does with the paths of other peers that contain the
// AS sequence of a path withdrawn, or whose AS path changed.
type Pruning uint8

const (
	// PruneRefresh, the default, sets them aside as soft does, but never
	// takes one back unasked: once no valid path is left, the router asks
	// the neighbors of the paths set aside for their current routes by a
	// route refresh (RFC 2918), sent behind its own withdrawal. A stale path
	// then cannot make forwarding loop, and no valid path is lost. Neighbors
	// without route refresh get their paths back as with soft pruning.
	PruneRefresh Pruning = iota
	// PruneSoft moves them to the rejected candidates, so that they come
	// back when no valid path is left, and prunes nothing when the router's
	// own import policy rejected a path. Inside the model it prunes as hard
	// does, outside it costs no reachability, but a path that comes back
	// may be stale and make forwarding loop until routes settle.
	PruneSoft
	// PruneHard removes them, admitted or rejected: the paper's design,
	// in which a router sends all neighbors the same path or none, and
	// export filters depend only on the Gao-Rexford class of a neighbor.
	// Outside that model, a withdrawal caused by a filter towards one
	// neighbor, or by the own import policy, also removes paths still
	// valid via another peer.
	PruneHard
	// PruneOff keeps them: a derivative of the original design.
	PruneOff
)

func (p Pruning) String() string {
	switch p {
	case PruneRefresh:
		return "refresh"
	case PruneSoft:
		return "soft"
	case PruneHard:
		return "hard"
	case PruneOff:
		return "off"
	}
	return fmt.Sprintf("Pruning(%d)", p)
}

// OperaOptions are the settings of OBGP. They apply to the whole process.
// The zero value: refresh pruning, iBGP paths unfiltered,
// AS_SET ordered canonically and confederation hops counted. The paper's is
// PruneHard, FilterIBGP, ReceivedSetOrder and IgnoreConfedHops.
type OperaOptions struct {
	Enabled bool
	Pruning Pruning
	// RefreshInterval is the least time between two route refreshes the
	// router asks of one neighbor under PruneRefresh: the waiting paths of
	// all prefixes go into one. GOBGP_OPERA_REFRESH_S, zero or unset for 1 s.
	RefreshInterval time.Duration
	// RefreshDelay is how long every route refresh to a neighbor waits at
	// least, so that withdrawals elsewhere reach the neighbor before it answers.
	// GOBGP_OPERA_REFRESH_DELAY_S, zero to ask at once.
	RefreshDelay time.Duration
	// ReceivedSetOrder compares the members of an AS_SET in the order
	// received and a confederation segment as AS 0, as the paper's code
	// did. By default a set is one hop of its members in ascending order:
	// the same paths compare alike, however their sets were written.
	ReceivedSetOrder bool
	// IgnoreConfedHops leaves the members of a confederation out of the
	// order and of pruning, as they are out of the AS path length (RFC
	// 5065). By default they count after the length and are hops: every hop
	// between members makes a path strictly worse, as one between ASes
	// does, and a member's withdrawal prunes only paths through it.
	// GOBGP_OPERA_CONFED "ignore".
	IgnoreConfedHops bool
	// FilterIBGP filters paths from iBGP peers as any others, as the
	// paper's code did. By default they pass without the import filter:
	// inside an AS the AS path does not grow, so the filter would compare
	// them unfairly with paths from other ASes. The threshold is still
	// over all admitted paths, so it holds for the whole AS.
	FilterIBGP bool
	// RouteServerAdmits lets a route server admit, prune and export as an
	// OBGP router, as the paper's code did. By default it is transparent:
	// it is no AS and adds none, so it passes every path on as plain GoBGP
	// does, and a client with Add-Path gets every path its filter allows
	// (RFC 7911, RFC 7947). Each client then admits as over direct sessions.
	// GOBGP_OPERA_RS "admit".
	RouteServerAdmits bool
	// PerNeighbor keeps one OBGP table per eBGP neighbor, see
	// opera_neighbor.go, with OBGP off one BGP table each (NS-BGP).
	// GOBGP_OPERA_EXPORT "neighbor".
	PerNeighbor bool
	// PlainRefresh offers no Enhanced Route Refresh (RFC 7313): the router
	// then asks every interval, as with a neighbor that lacks it, and MRAI
	// holds back refresh answers too. GOBGP_OPERA_ENHANCED_REFRESH "off".
	PlainRefresh bool
	// OwnPathsOut keeps a neighbor's own paths and the paths through its AS
	// out of its table per neighbor, as NS-BGP does: they no longer count for
	// the threshold, so the neighbor gets the worst path it can use. By
	// default they go in for the threshold and are never sent back.
	// GOBGP_OPERA_OWN "out".
	OwnPathsOut bool
	// SelectiveRefresh lets PruneRefresh wait only for the set-aside paths
	// that may be stale: those that contain a path withdrawn or changed
	// after they came, until their neighbor sends again. The best other one
	// comes back at once, as with soft pruning, also after a lost session,
	// which makes no path stale. By default every set-aside path of a
	// neighbor with route refresh waits. GOBGP_OPERA_REFRESH_WAIT "suspect".
	SelectiveRefresh bool
}

var operaOptions atomic.Pointer[OperaOptions]

func init() {
	operaOptions.Store(&OperaOptions{})
}

// InitOperaFromEnv reads the OBGP settings: GOBGP_OPERA_ENABLED enables OBGP
// if it is "1" or "true". GOBGP_OPERA_PRUNING is "refresh", "soft",
// "hard" (also "true" or "1"), or "off" (also
// "false" or "0"). GOBGP_OPERA_AS_SET
// "received" orders AS_SET members as received. GOBGP_OPERA_IBGP "filter"
// filters iBGP paths as any others (FilterIBGP). GOBGP_OPERA_CONFED "ignore"
// leaves confederation members out of the order (IgnoreConfedHops).
// GOBGP_OPERA_RS "admit" lets a route server select as OBGP (RouteServerAdmits).
// GOBGP_OPERA_EXPORT "neighbor" keeps a table per neighbor (PerNeighbor).
// GOBGP_OPERA_ENHANCED_REFRESH "off" offers no Enhanced Route Refresh (PlainRefresh).
// GOBGP_OPERA_OWN "out" keeps a neighbor's own paths out of its table (OwnPathsOut).
// GOBGP_OPERA_REFRESH_WAIT "suspect" waits only for paths that may be stale (SelectiveRefresh).
// GOBGP_OPERA_REFRESH_S and GOBGP_OPERA_REFRESH_DELAY_S are seconds from 0 to
// operaMaxSeconds. A variable unset or empty keeps its default, case is
// ignored. Any other value is an error that names the variable and the
// values it accepts, so that a typo cannot run another mode. On an error the
// settings stay unchanged.
func InitOperaFromEnv() (OperaOptions, error) {
	var errs []error
	flag := func(name, value string, off, on []string) bool {
		b, err := operaFlag(name, value, off, on)
		errs = append(errs, err)
		return b
	}
	seconds := func(name, value string) time.Duration {
		d, err := operaSeconds(name, value)
		errs = append(errs, err)
		return d
	}
	o := OperaOptions{
		Enabled:           flag("GOBGP_OPERA_ENABLED", os.Getenv("GOBGP_OPERA_ENABLED"), []string{"false", "0"}, []string{"true", "1"}),
		ReceivedSetOrder:  flag("GOBGP_OPERA_AS_SET", os.Getenv("GOBGP_OPERA_AS_SET"), []string{"canonical"}, []string{"received"}),
		FilterIBGP:        flag("GOBGP_OPERA_IBGP", os.Getenv("GOBGP_OPERA_IBGP"), []string{"native"}, []string{"filter"}),
		IgnoreConfedHops:  flag("GOBGP_OPERA_CONFED", os.Getenv("GOBGP_OPERA_CONFED"), []string{"count"}, []string{"ignore"}),
		RouteServerAdmits: flag("GOBGP_OPERA_RS", os.Getenv("GOBGP_OPERA_RS"), []string{"transparent"}, []string{"admit"}),
		PerNeighbor:       flag("GOBGP_OPERA_EXPORT", os.Getenv("GOBGP_OPERA_EXPORT"), []string{"one"}, []string{"neighbor"}),
		OwnPathsOut:       flag("GOBGP_OPERA_OWN", os.Getenv("GOBGP_OPERA_OWN"), []string{"in"}, []string{"out"}),
		SelectiveRefresh:  flag("GOBGP_OPERA_REFRESH_WAIT", os.Getenv("GOBGP_OPERA_REFRESH_WAIT"), []string{"all"}, []string{"suspect"}),
		PlainRefresh:      flag("GOBGP_OPERA_ENHANCED_REFRESH", os.Getenv("GOBGP_OPERA_ENHANCED_REFRESH"), []string{"on", "true", "1"}, []string{"off", "false", "0"}),
		RefreshInterval:   seconds("GOBGP_OPERA_REFRESH_S", os.Getenv("GOBGP_OPERA_REFRESH_S")),
		RefreshDelay:      seconds("GOBGP_OPERA_REFRESH_DELAY_S", os.Getenv("GOBGP_OPERA_REFRESH_DELAY_S")),
	}
	switch v := os.Getenv("GOBGP_OPERA_PRUNING"); strings.ToLower(v) {
	case "", "refresh":
		o.Pruning = PruneRefresh
	case "soft":
		o.Pruning = PruneSoft
	case "hard", "true", "1":
		o.Pruning = PruneHard
	case "off", "false", "0":
		o.Pruning = PruneOff
	default:
		errs = append(errs, operaInvalid("GOBGP_OPERA_PRUNING", v, "refresh, soft, hard, true, 1, off, false, 0"))
	}
	if err := errors.Join(errs...); err != nil {
		return OperaOptions{}, err
	}
	SetOperaOptions(o)
	return o, nil
}

// operaMaxSeconds bounds GOBGP_OPERA_REFRESH_S and GOBGP_OPERA_REFRESH_DELAY_S.
const operaMaxSeconds = 3600

func operaInvalid(name, value, accepted string) error {
	return fmt.Errorf("%s=%q is not valid: accepted are %s, or unset", name, value, accepted)
}

// operaFlag reads a setting of two states, case ignored: a value in on is
// true, in off or empty false, any other an error.
func operaFlag(name, value string, off, on []string) (bool, error) {
	v := strings.ToLower(value)
	switch {
	case v == "" || slices.Contains(off, v):
		return false, nil
	case slices.Contains(on, v):
		return true, nil
	}
	return false, operaInvalid(name, value, strings.Join(slices.Concat(off, on), ", "))
}

// operaSeconds reads a time in seconds: empty is 0, else a finite number
// from 0 to operaMaxSeconds.
func operaSeconds(name, value string) (time.Duration, error) {
	if value == "" {
		return 0, nil
	}
	s, err := strconv.ParseFloat(value, 64)
	if err != nil || math.IsNaN(s) || s < 0 || s > operaMaxSeconds {
		return 0, operaInvalid(name, value, fmt.Sprintf("seconds from 0 to %d", operaMaxSeconds))
	}
	return time.Duration(s * float64(time.Second)), nil
}

// SetOperaOptions replaces the OBGP settings.
func SetOperaOptions(o OperaOptions) {
	operaOptions.Store(&o)
}

func GetOperaOptions() OperaOptions {
	return *operaOptions.Load()
}

// OperaEnhancedRefresh tells whether the router offers Enhanced Route
// Refresh: with OBGP on, unless PlainRefresh.
func OperaEnhancedRefresh() bool {
	o := operaOptions.Load()
	return o.Enabled && !o.PlainRefresh
}

func IsOperaEnabled() bool {
	return operaOptions.Load().Enabled
}

// IsOperaOwnPathsOut tells whether a neighbor's own paths stay out of its table (OwnPathsOut).
func IsOperaOwnPathsOut() bool {
	return operaOptions.Load().OwnPathsOut
}

// isOperaSelectiveRefresh tells whether PruneRefresh waits only for suspect paths (SelectiveRefresh).
func isOperaSelectiveRefresh() bool {
	o := operaOptions.Load()
	return o.Pruning == PruneRefresh && o.SelectiveRefresh
}

func isOperaPruning() bool {
	return operaOptions.Load().Pruning != PruneOff
}

// isOperaPrunedBy tells whether a withdrawal or replacement p prunes. Unless
// FilterIBGP, an iBGP peer withdraws or replaces its path whenever its export
// path changes, also when split horizon keeps it from passing on its new
// one. That says nothing about the paths through the old one.
func isOperaPrunedBy(p *Path) bool {
	return isOperaPruning() && !(!operaOptions.Load().FilterIBGP && p.IsIBGP())
}

func isOperaSoftPruning() bool {
	p := operaOptions.Load().Pruning
	return p == PruneSoft || p == PruneRefresh
}

// OperaWaiting are the neighbors to ask for their current route under
// PruneRefresh: those of the valid paths set aside, once no valid path is
// left. Empty otherwise.
func (dest *Destination) OperaWaiting() []*PeerInfo {
	out := dest.operaWaitingOwn()
	for _, v := range dest.operaViewList() {
		out = append(out, v.dest.operaWaitingOwn()...)
	}
	return out
}

// OperaRedundant tells whether path p, received again, changes nothing, so
// that it needs neither the decision nor the tables per neighbor: OBGP is
// on, the destination holds a valid path from the same source and path ID
// with the same attributes, admitted in the main table, set aside or pruned
// in no table, and no table waits for a route refresh. A route refresh
// resends every path of a neighbor, most of them unchanged; a path set
// aside must still come back. The caller asks before it updates the table.
func (dest *Destination) OperaRedundant(p *Path) bool {
	if dest == nil || !IsOperaEnabled() || !isOperaValid(p) || p.IsLocal() || p.IsStale() || p.IsRejected() {
		return false
	}
	i := slices.IndexFunc(dest.knownPathList, p.EqualBySourceAndPathID)
	if i < 0 {
		return false
	}
	held := dest.knownPathList[i]
	if !isOperaValid(held) || held.IsStale() || held.IsRejected() || !held.Equal(p) {
		return false
	}
	k := operaKey(p)
	aside := func(d *Destination) bool {
		same := func(q *Path) bool { return operaKey(q) == k }
		return slices.ContainsFunc(d.operaSuppressed(), same) || slices.ContainsFunc(d.operaPruned(), same)
	}
	if aside(dest) || slices.ContainsFunc(dest.operaViewList(), func(v *operaView) bool { return aside(v.dest) }) {
		return false
	}
	return len(dest.OperaWaiting()) == 0
}

func (dest *Destination) operaWaitingOwn() []*PeerInfo {
	if operaOptions.Load().Pruning != PruneRefresh {
		return nil
	}
	for _, p := range dest.knownPathList {
		if isOperaValid(p) {
			return nil
		}
	}
	var out []*PeerInfo
	for _, p := range dest.operaSuppressed() {
		if isOperaValid(p) && p.GetSource() != nil && dest.operaWaits(p) {
			out = append(out, p.GetSource())
		}
	}
	return out
}

// operaWaits tells whether set-aside path p comes back only with its
// neighbor's answer to a route refresh: under PruneRefresh if the neighbor
// answers one, with SelectiveRefresh only if p may be stale.
func (dest *Destination) operaWaits(p *Path) bool {
	if operaOptions.Load().Pruning != PruneRefresh || !refreshCapable(p) {
		return false
	}
	return !isOperaSelectiveRefresh() || dest.opera != nil && slices.Contains(dest.opera.suspect, p)
}

// operaSuspect marks set-aside path p as possibly stale under SelectiveRefresh.
func (dest *Destination) operaSuspect(p *Path) {
	if dest.opera != nil && !slices.Contains(dest.opera.suspect, p) {
		dest.opera.suspect = append(dest.opera.suspect, p)
	}
}

// operaSuppressedAll tells whether every valid path set aside passes ok.
func (dest *Destination) operaSuppressedAll(ok func(*Path) bool) bool {
	for _, p := range dest.operaSuppressed() {
		if isOperaValid(p) && !ok(p) {
			return false
		}
	}
	return true
}

// IsOperaFamily tells whether OBGP selects the paths of a family.
func IsOperaFamily(f bgp.Family) bool { return isOperaFamily(f) }

// RouteServerTransparent tells whether a route server passes the paths of a
// family on as plain GoBGP does, see RouteServerAdmits.
func RouteServerTransparent(f bgp.Family) bool {
	return isOperaFamily(f) && !operaOptions.Load().RouteServerAdmits
}

// operaSelects tells whether OBGP selects in this destination: not in a
// transparent route server's.
func (dest *Destination) operaSelects(f bgp.Family) bool {
	return isOperaFamily(f) && !(dest.routeServer && RouteServerTransparent(f))
}

// isOperaFamily reports whether OBGP applies to family f. OBGP is limited to
// unicast. Other families such as RTC, which must consider all paths
// (RFC 4684), keep the standard behavior.
func isOperaFamily(f bgp.Family) bool {
	return IsOperaEnabled() && (f == bgp.RF_IPv4_UC || f == bgp.RF_IPv6_UC)
}

// operaImportAccept reports whether cand passes the OBGP import filter: it
// must be strictly better than the worst valid path in known. Withdrawals
// always pass, and the first valid candidate initializes the threshold.
func operaImportAccept(known []*Path, cand *Path) bool {
	if !isOperaFamily(cand.GetFamily()) || cand.IsWithdraw {
		return true
	}
	if !operaOptions.Load().FilterIBGP && cand.IsIBGP() {
		return true
	}

	var worst *Path
	for _, existing := range known {
		if !isOperaValid(existing) {
			continue
		}
		if worst == nil || isWorseOperaPath(existing, worst) {
			worst = existing
		}
	}
	if worst == nil {
		return true
	}
	return isBetterOperaPath(cand, worst)
}

// OBGP separates route propagation from local route choice. Peers are sent
// the worst admitted path (the export path), while the local choice, used for
// the FIB and best-path watchers, remains GoBGP's standard best path and
// multipath selection over the admitted paths. Forwarding over any admitted
// path is loop-free: a path is only admitted if it is not worse than the
// router's own export path, so the export path length strictly decreases
// along every forwarding hop.
//
// Selecting the export path costs O(n) comparisons for n admitted paths,
// which is bounded by the number of peers.

// GetExportChanges is GetChanges for the path advertised to peers.
func (u *Update) GetExportChanges(id string, as uint32) (*Path, *Path) {
	if !u.isOpera() || u.plain {
		best, old, _ := u.GetChanges(id, as, false)
		return best, old
	}
	export := &Update{
		KnownPathList:    exportPathList(id, as, u.KnownPathList),
		OldKnownPathList: exportPathList(id, as, u.OldKnownPathList),
	}
	best, old, _ := export.GetChanges(id, as, false)
	return best, old
}

func (u *Update) isOpera() bool {
	for _, l := range [][]*Path{u.KnownPathList, u.OldKnownPathList} {
		if len(l) > 0 {
			return isOperaFamily(l[0].GetFamily())
		}
	}
	return false
}

// GetExportPathList is GetBestPathList for the paths advertised to peers.
func (manager *TableManager) GetExportPathList(id string, as uint32, rfList []bgp.Family) []*Path {
	if !IsOperaEnabled() || SelectionOptions.DisableBestPathSelection {
		return manager.GetBestPathList(id, as, rfList)
	}
	if manager.routeServer && !operaOptions.Load().RouteServerAdmits {
		return manager.GetBestPathList(id, as, rfList)
	}
	paths := make([]*Path, 0, manager.getDestinationCount(rfList))
	for _, t := range manager.tables(rfList...) {
		if !isOperaFamily(t.Family) {
			paths = append(paths, t.Bests(id, as)...)
			continue
		}
		for _, dst := range t.GetDestinations() {
			if p := getOperaWorstPath(id, as, dst.knownPathList); p != nil {
				paths = append(paths, p)
			}
		}
	}
	return paths
}

func exportPathList(id string, as uint32, pathList []*Path) []*Path {
	if p := getOperaWorstPath(id, as, pathList); p != nil {
		return []*Path{p}
	}
	return nil
}

// getOperaWorstPath returns the worst valid path according to the OBGP order.
func getOperaWorstPath(id string, as uint32, pathList []*Path) *Path {
	var worst *Path
	for _, p := range pathList {
		if rsFilter(id, as, p) || !isOperaValid(p) {
			continue
		}
		if worst == nil || isWorseOperaPath(p, worst) {
			worst = p
		}
	}
	return worst
}

// compareOperaPath orders paths by AS path length first and then
// lexicographically by ASN. It returns -1 if a is better than b, 1 if a is
// worse and 0 if both AS paths are equal. Paths with AS_SET or confederation
// segments are ordered by their hops, see operaHops and asFacts.
func compareOperaPath(a, b *Path) int {
	// Each AS path looked up once and walked once for what the order asks.
	x, y := asSegments(a), asSegments(b)
	fx, fy := asFactsOf(x), asFactsOf(y)
	if c := cmp.Compare(fx.length, fy.length); c != 0 {
		return c
	}
	o := operaOptions.Load()
	if !o.ReceivedSetOrder && !o.IgnoreConfedHops {
		if c := cmp.Compare(fx.confedHops, fy.confedHops); c != 0 {
			return c
		}
	}
	if !o.ReceivedSetOrder && (fx.setOrConfed || fy.setOrConfed) {
		return slices.CompareFunc(operaHops(a), operaHops(b), slices.Compare[[]uint32])
	}
	return compareAsSegments(x, y) // the same order for sequences, without allocating hops
}

// asFacts of an AS path: its length as GetAsPathLen counts it, its confederation
// members, a set counting as one, and whether it has a set or confederation segment.
type asFacts struct {
	length, confedHops int
	setOrConfed        bool
}

func asFactsOf(segments []bgp.AsPathParamInterface) asFacts {
	var f asFacts
	for _, segment := range segments {
		f.length += segment.ASLen()
		switch segment.GetType() {
		case bgp.BGP_ASPATH_ATTR_TYPE_SEQ:
		case bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SEQ:
			f.confedHops += len(segment.GetAS())
			f.setOrConfed = true
		case bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SET:
			f.confedHops++
			f.setOrConfed = true
		default:
			f.setOrConfed = true
		}
	}
	return f
}

func compareAsSegments(a, b []bgp.AsPathParamInterface) int {
	x, y := asWalk{segments: a}, asWalk{segments: b}
	for {
		u, more := x.next()
		v, also := y.next()
		switch {
		case !more || !also:
			return cmp.Compare(boolInt(more), boolInt(also))
		case u != v:
			return cmp.Compare(u, v)
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func asSegments(p *Path) []bgp.AsPathParamInterface {
	if aspath := p.GetAsPath(); aspath != nil {
		return aspath.Value
	}
	return nil
}

// asWalk gives the numbers of GetAsList one at a time: those of sequences
// and sets, a 0 for any other segment.
type asWalk struct {
	segments []bgp.AsPathParamInterface
	i, j     int
	as       []uint32 // of segment i, read once: GetAS of a 2-byte segment makes a list
	read     bool
}

func (w *asWalk) next() (uint32, bool) {
	for w.i < len(w.segments) {
		s := w.segments[w.i]
		if t := s.GetType(); t == bgp.BGP_ASPATH_ATTR_TYPE_SEQ || t == bgp.BGP_ASPATH_ATTR_TYPE_SET {
			if !w.read {
				w.as, w.read = s.GetAS(), true
			}
			if w.j < len(w.as) {
				w.j++
				return w.as[w.j-1], true
			}
		} else if w.j == 0 {
			w.j = 1
			return 0, true
		}
		w.i, w.j, w.read = w.i+1, 0, false
	}
	return 0, false
}

// operaHops is the AS path as the hops the OBGP order and pruning look at.
// An AS of a sequence is a hop, a set is one hop of its members in ascending
// order, and so are the members of confederation segments unless
// IgnoreConfedHops. With ReceivedSetOrder every listed AS is a hop, as
// GetAsList lists them.
func operaHops(p *Path) [][]uint32 {
	var hops [][]uint32
	if operaOptions.Load().ReceivedSetOrder {
		for _, as := range p.GetAsList() {
			hops = append(hops, []uint32{as})
		}
		return hops
	}
	if aspath := p.GetAsPath(); aspath != nil {
		for _, segment := range aspath.Value {
			t := segment.GetType()
			if (t == bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SEQ || t == bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SET) && operaOptions.Load().IgnoreConfedHops {
				continue
			}
			switch t {
			case bgp.BGP_ASPATH_ATTR_TYPE_SEQ, bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SEQ:
				for _, as := range segment.GetAS() {
					hops = append(hops, []uint32{as})
				}
			case bgp.BGP_ASPATH_ATTR_TYPE_SET, bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SET:
				set := slices.Clone(segment.GetAS())
				slices.Sort(set)
				hops = append(hops, slices.Compact(set))
			}
		}
	}
	return hops
}

func sameOperaHops(a, b *Path) bool {
	return slices.EqualFunc(operaHops(a), operaHops(b), slices.Equal[[]uint32])
}

func isBetterOperaPath(newPath, existingPath *Path) bool {
	if newPath == nil || existingPath == nil {
		return false
	}
	return compareOperaPath(newPath, existingPath) < 0
}

func isWorseOperaPath(newPath, existingPath *Path) bool {
	if newPath == nil || existingPath == nil {
		return false
	}
	return compareOperaPath(newPath, existingPath) > 0
}

// operaState holds the per-destination OBGP state beyond the admitted paths
// in knownPathList. It is allocated only when needed, so a destination
// without OBGP state costs a single nil pointer.
type operaState struct {
	// suppressed holds the candidates rejected by the import filter, at most
	// one per source and path ID. Together with knownPathList it forms the
	// complete candidate set of the destination.
	suppressed []*Path
	// pruned holds what hard pruning took out, at most one per source and
	// path ID, until its source sends again. It is never admitted again, but
	// a table built later for a neighbor gets it, as its source still sends
	// it (OperaCandidates).
	pruned []*Path
	// suspect holds the set-aside paths that may be stale under
	// SelectiveRefresh: each contains a path withdrawn or changed after it
	// came. It is gone with the path, once its neighbor sends again.
	suspect []*Path
}

// OperaSetAside lists the paths OBGP keeps without admitting them, for
// tools that show a table; it changes nothing.
func (dest *Destination) OperaSetAside() []*Path {
	return slices.Clone(dest.operaSuppressed())
}

func (dest *Destination) operaSuppressed() []*Path {
	if dest.opera == nil {
		return nil
	}
	return dest.opera.suppressed
}

func (dest *Destination) operaSuppress(p *Path) {
	if dest.opera == nil {
		dest.opera = &operaState{}
	}
	dest.opera.suppressed = append(dest.opera.suppressed, p)
}

func (dest *Destination) setOperaSuppressed(l []*Path) {
	if len(l) == 0 && len(dest.operaPruned()) == 0 {
		dest.opera = nil
		return
	}
	if dest.opera == nil {
		dest.opera = &operaState{}
	}
	dest.opera.suppressed = l
	if len(dest.opera.suspect) > 0 {
		dest.opera.suspect = slices.DeleteFunc(slices.Clone(dest.opera.suspect), func(p *Path) bool { return !slices.Contains(l, p) })
	}
}

func (dest *Destination) operaSuspects() []*Path {
	if dest.opera == nil {
		return nil
	}
	return dest.opera.suspect
}

func (dest *Destination) operaPruned() []*Path {
	if dest.opera == nil {
		return nil
	}
	return dest.opera.pruned
}

func (dest *Destination) setOperaPruned(l []*Path) {
	if len(l) == 0 && len(dest.operaSuppressed()) == 0 {
		dest.opera = nil
		return
	}
	if dest.opera == nil {
		dest.opera = &operaState{}
	}
	dest.opera.pruned = l
}

// operaDropPruned forgets the pruned path of p's source: whatever the source
// sends now replaces it.
func (dest *Destination) operaDropPruned(p *Path) {
	l := dest.operaPruned()
	for i, s := range l {
		if p.EqualBySourceAndPathID(s) {
			dest.setOperaPruned(slices.Delete(slices.Clone(l), i, i+1))
			return
		}
	}
}

// operaHolds tells whether the table holds any path, admitted, set aside
// or pruned.
func (dest *Destination) operaHolds() bool {
	return len(dest.knownPathList) > 0 || len(dest.operaSuppressed()) > 0 || len(dest.operaPruned()) > 0
}

// operaUnsuppress removes the suppressed path with the same source and path
// ID as p and returns it, or nil if there is none.
func (dest *Destination) operaUnsuppress(p *Path) *Path {
	l := dest.operaSuppressed()
	for i, s := range l {
		if p.EqualBySourceAndPathID(s) {
			dest.setOperaSuppressed(append(l[:i], l[i+1:]...))
			return s
		}
	}
	return nil
}

// OperaRefreshCapable tells whether the neighbor at an address answers a
// route refresh. The server sets it, nil means all do.
var OperaRefreshCapable atomic.Pointer[func(netip.Addr) bool]

func refreshCapable(p *Path) bool {
	f := OperaRefreshCapable.Load()
	return f == nil || p.GetSource() == nil || (*f)(p.GetSource().Address)
}

// operaReadmit re-admits the best suppressed path according to the OBGP
// order once no valid path is left, so that a destination stays reachable
// while a neighbor still advertises a valid path. The choice depends only on
// the current state, not on the order in which paths arrived.
func (dest *Destination) operaReadmit() {
	refresh := operaOptions.Load().Pruning == PruneRefresh
	if refresh && dest.operaSuppressedAll(dest.operaWaits) {
		return // the neighbors are asked instead, see OperaWaiting
	}
	for _, p := range dest.knownPathList {
		if isOperaValid(p) {
			return
		}
	}
	idx := -1
	l := dest.operaSuppressed()
	for i, p := range l {
		if !isOperaValid(p) || dest.operaWaits(p) { // those neighbors are asked
			continue
		}
		if idx == -1 || isOperaPreferred(p, l[idx]) {
			idx = i
		}
	}
	if idx == -1 {
		return
	}
	p := l[idx]
	dest.setOperaSuppressed(append(l[:idx], l[idx+1:]...))
	dest.insertSort(p)
}

func isOperaValid(p *Path) bool {
	return p != nil && !p.IsWithdraw && !p.IsNexthopInvalid
}

// isOperaPreferred reports whether a is preferred over b. Paths with equal
// AS paths are ordered by source address and path ID, which makes the order
// strict and total.
func isOperaPreferred(a, b *Path) bool {
	if isBetterOperaPath(a, b) {
		return true
	}
	if isBetterOperaPath(b, a) {
		return false
	}
	if c := a.GetSource().Address.Compare(b.GetSource().Address); c != 0 {
		return c < 0
	}
	return a.remoteID < b.remoteID
}

// operaPruneSupersets removes every candidate, admitted or suppressed, whose AS
// path contains the hops of base as a contiguous subsequence. With
// soft pruning, admitted ones become suppressed instead, and suppressed ones
// stay.
func (dest *Destination) operaPruneSupersets(base *Path) {
	baseHops := operaHops(base)
	if len(baseHops) == 0 {
		return
	}
	if isOperaSoftPruning() {
		n := 0
		selective := isOperaSelectiveRefresh()
		for _, other := range dest.knownPathList {
			if containsHopSubsequence(operaHops(other), baseHops) {
				dest.operaSuppress(other) // keeps its local ID: it may come back
				if selective {
					dest.operaSuspect(other)
				}
				continue
			}
			dest.knownPathList[n] = other
			n++
		}
		dest.knownPathList = dest.knownPathList[:n]
		// Paths set aside before may contain the old path as well: with SelectiveRefresh they wait too.
		for _, other := range dest.operaSuppressed() {
			if selective && containsHopSubsequence(operaHops(other), baseHops) {
				dest.operaSuspect(other)
			}
		}
		return
	}

	var gone []*Path
	keep := func(l []*Path) []*Path {
		n := 0
		for _, other := range l {
			if containsHopSubsequence(operaHops(other), baseHops) {
				// The path is gone from the destination; a later
				// re-advertisement gets a new local ID.
				if other.localID != 0 {
					dest.localIdMap.Unflag(uint(other.localID))
				}
				gone = append(gone, other)
				continue
			}
			l[n] = other
			n++
		}
		return l[:n]
	}
	dest.knownPathList = keep(dest.knownPathList)
	if dest.opera != nil {
		dest.setOperaSuppressed(keep(dest.opera.suppressed))
	}
	if len(gone) > 0 {
		dest.setOperaPruned(append(slices.Clone(dest.operaPruned()), gone...))
	}
}

func containsHopSubsequence(haystack, needle [][]uint32) bool {
	if len(needle) == 0 || len(needle) > len(haystack) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if slices.EqualFunc(haystack[i:i+len(needle)], needle, slices.Equal[[]uint32]) {
			return true
		}
	}
	return false
}
