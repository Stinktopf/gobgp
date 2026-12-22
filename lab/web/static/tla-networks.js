// The networks of a model check, drawn with the lab's topology view once they show: a folded group draws when it
// opens. Pictures only, nothing to select, move or zoom. The links that come up later are dashed. data-keyed="false"
// leaves the legend out, as in the rows of a check, where the line beside the map names the relations.
(() => {
  const draw = (el) => {
    if (el.dataset.drawn) return;
    el.dataset.drawn = "1";
    const n = JSON.parse(el.dataset.network);
    const cy = Graph.view(el, n.topology, { node: 10, label: 10, padding: 20, keyed: el.dataset.keyed !== "false", styles: [{ selector: "edge.later", style: { "line-style": "dashed", "line-dash-pattern": [7, 5] } }] });
    cy.autounselectify(true);
    cy.userPanningEnabled(false);
    cy.userZoomingEnabled(false);
    for (const [a, b] of n.later) cy.$id([a, b].sort().join("|")).addClass("later");
  };
  const seen = new IntersectionObserver((entries) => entries.forEach((e) => { if (e.isIntersecting && e.target.offsetWidth) draw(e.target); }));
  document.querySelectorAll("[data-network]").forEach((el) => seen.observe(el));
})();
