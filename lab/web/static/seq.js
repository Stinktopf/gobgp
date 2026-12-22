// A sequence diagram of a behavior: one column per router, one arrow per message with its path, an event as a bar
// across all columns, and how it ends at the bottom. The same steps the simulator's map plays, at a glance.
// Seq.draw(el, {names, steps, end}): names per router index, steps of kind deliver (from, to, label), event (label)
// or refresh (from, to), end a line of text or none. Colors come from the seq-* classes of styles.css.
(() => {
  const NS = "http://www.w3.org/2000/svg";
  const el = (tag, a, p, text) => {
    const e = document.createElementNS(NS, tag);
    for (const k in a) e.setAttribute(k, a[k]);
    if (text !== undefined) e.textContent = text;
    if (p) p.appendChild(e);
    return e;
  };
  function draw(box, d) {
    const used = [];
    for (const s of d.steps) for (const r of [s.from, s.to]) if (r !== undefined && r !== null && !used.includes(r)) used.push(r);
    for (let i = 0; i < d.names.length; i++) if (!used.includes(i)) used.push(i);
    // Lanes wide enough that each label fits between its lanes and each name in its box, about 7 px a character.
    const idx = new Map(used.map((r, k) => [r, k]));
    const fits = d.steps.filter((s) => s.kind !== "event" && s.label && s.from !== s.to)
      .map((s) => (String(s.label).length * 7 + 16) / Math.abs(idx.get(s.to) - idx.get(s.from)));
    const W = Math.ceil(Math.max(112, ...used.map((r) => String(d.names[r]).length * 8.5 + 32), ...fits));
    const H = 40, top = 52, pad = 12, col = new Map(used.map((r, k) => [r, pad + W / 2 + k * W]));
    const rows = d.steps.length + (d.end ? 1 : 0), width = pad * 2 + W * used.length, height = top + rows * H + 56;
    const svg = el("svg", { viewBox: `0 0 ${width} ${height}`, width, height, class: "seq", role: "img", "aria-label": "Sequence of messages" });
    const defs = el("defs", {}, svg), m = el("marker", { id: "seq-head", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, defs);
    el("path", { d: "M0,0 L10,5 L0,10 z", class: "seq-head" }, m);
    const head = (y) => used.forEach((r) => {
      el("rect", { x: col.get(r) - W / 2 + 8, y, width: W - 16, height: 30, rx: 6, class: "seq-box" }, svg);
      el("text", { x: col.get(r), y: y + 20, "text-anchor": "middle", class: "seq-name" }, svg, d.names[r]);
    });
    used.forEach((r) => el("line", { x1: col.get(r), y1: top - 16, x2: col.get(r), y2: height - 40, class: "seq-life" }, svg));
    head(6);
    d.steps.forEach((s, i) => {
      const y = top + i * H + H / 2 + 6;
      if (s.kind === "event") {
        el("rect", { x: pad + 4, y: y - 14, width: width - 2 * pad - 8, height: 24, rx: 4, class: "seq-event" }, svg);
        el("text", { x: width / 2, y: y + 2, "text-anchor": "middle", class: "seq-event-text" }, svg, s.label);
        return;
      }
      const a = col.get(s.from), b = col.get(s.to), dir = Math.sign(b - a) || 1;
      el("line", { x1: a, y1: y, x2: b - dir * 2, y2: y, class: s.kind === "refresh" ? "seq-arrow seq-refresh" : "seq-arrow", "marker-end": "url(#seq-head)" }, svg);
      el("text", { x: (a + b) / 2, y: y - 6, "text-anchor": "middle", class: "seq-label" }, svg, s.kind === "refresh" ? "route refresh" : s.label);
    });
    if (d.end) {
      const y = top + d.steps.length * H + H / 2 + 6;
      el("rect", { x: pad + 4, y: y - 14, width: width - 2 * pad - 8, height: 24, rx: 4, class: "seq-end" }, svg);
      el("text", { x: width / 2, y: y + 2, "text-anchor": "middle", class: "seq-end-text" }, svg, d.end);
    }
    head(height - 40);
    box.replaceChildren(svg);
  }
  window.Seq = { draw };
  for (const box of document.querySelectorAll("[data-seq]")) draw(box, JSON.parse(box.dataset.seq));
})();
