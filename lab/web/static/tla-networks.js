// The networks of a model check, drawn with the lab's topology view once they show: a folded group draws when it
// opens. Pictures only, nothing to select, move or zoom. The links that come up later are dashed. data-keyed="false"
// leaves the legend out, as in the rows of a check, where the line beside the map names the relations.
(() => {
  // Larger arrowheads than in the editor, as these maps are small, and the links that come up later dashed.
  const EXTRA = [{ selector: "edge.p2c, edge.c2p", style: { "arrow-scale": 1.5 } },
                 { selector: "edge.later", style: { "line-style": "dashed", "line-dash-pattern": [7, 5] } }];
  const drawn = [];
  const draw = (el) => {
    if (el.dataset.drawn) return;
    el.dataset.drawn = "1";
    const n = JSON.parse(el.dataset.network);
    const cy = Graph.view(el, n.topology, { node: 10, label: 10, padding: 20, keyed: el.dataset.keyed !== "false", styles: EXTRA });
    drawn.push(cy);
    cy.autounselectify(true);
    cy.userPanningEnabled(false);
    cy.userZoomingEnabled(false);
    for (const [a, b] of n.later) cy.$id([a, b].sort().join("|")).addClass("later");
  };
  // A switch of the color scheme draws them again in its colors, as the other topology views do.
  document.addEventListener("lab:theme", () => drawn.forEach((cy) => cy.style([...Graph.style(() => cy, { node: 10, label: 10 }), ...EXTRA])));
  const seen = new IntersectionObserver((entries) => entries.forEach((e) => { if (e.isIntersecting && e.target.offsetWidth) draw(e.target); }));
  document.querySelectorAll("[data-network]").forEach((el) => seen.observe(el));
})();
