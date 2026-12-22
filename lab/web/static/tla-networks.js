// The networks of a model check, drawn with the lab's topology view once they show: a folded group draws when it
// opens. The links that come up later are dashed.
(() => {
  const draw = (el) => {
    if (el.dataset.drawn) return;
    el.dataset.drawn = "1";
    const n = JSON.parse(el.dataset.network);
    const cy = Graph.view(el, n.topology, { node: 10, label: 10, padding: 20, styles: [{ selector: "edge.later", style: { "line-style": "dashed", "line-dash-pattern": [7, 5] } }] });
    for (const [a, b] of n.later) cy.$id([a, b].sort().join("|")).addClass("later");
  };
  const seen = new IntersectionObserver((entries) => entries.forEach((e) => { if (e.isIntersecting && e.target.offsetWidth) draw(e.target); }));
  document.querySelectorAll("[data-network]").forEach((el) => seen.observe(el));
})();
