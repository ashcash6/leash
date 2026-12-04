(() => {
  if (window.__z) return;
  const st = document.createElement("style");
  st.textContent = `
  html{overflow:hidden!important;background:#05080f!important}
  body{transform-origin:0 0;transition:transform .8s cubic-bezier(.3,.7,.2,1)}
  #z-mask{position:fixed;z-index:2147483000;border-radius:18px;pointer-events:none;opacity:0;transition:opacity .5s,left .8s,top .8s,width .8s,height .8s;
    box-shadow:0 0 0 4000px rgba(4,7,15,.78)}
  #z-mask.on{opacity:1}
  #z-cap{position:fixed;left:0;right:0;top:46px;z-index:2147483100;text-align:center;pointer-events:none;
    font-family:Inter,"Segoe UI",system-ui,sans-serif;opacity:0;transition:opacity .4s}
  #z-cap.on{opacity:1}
  #z-cap span{display:inline-block;background:rgba(6,10,20,.92);color:#fff;font-size:56px;font-weight:800;letter-spacing:-.01em;
    padding:14px 36px;border-radius:16px;border:1px solid rgba(255,255,255,.14)}
  #z-tag{position:fixed;left:50%;bottom:46px;transform:translateX(-50%);z-index:2147483100;pointer-events:none;opacity:0;transition:opacity .4s;
    font-family:Inter,"Segoe UI",system-ui,sans-serif;font-size:34px;font-weight:700;color:#ffd23f;background:rgba(6,10,20,.92);
    border:2px solid #ffd23f;border-radius:999px;padding:10px 30px;white-space:nowrap}
  #z-tag.on{opacity:1}
  #z-cur{position:fixed;width:44px;height:44px;z-index:2147483600;pointer-events:none;opacity:0;
    transition:left .8s cubic-bezier(.3,.7,.3,1),top .8s cubic-bezier(.3,.7,.3,1),opacity .3s}
  #z-cur.on{opacity:1}
  .z-ring{position:fixed;width:20px;height:20px;border-radius:50%;border:4px solid #ffd23f;z-index:2147483590;pointer-events:none;
    transform:translate(-50%,-50%) scale(.4);transition:transform .5s ease-out,opacity .5s ease-out}`;
  document.documentElement.appendChild(st);
  const mk = (id) => { const d = document.createElement("div"); d.id = id; document.documentElement.appendChild(d); return d; };
  const mask = mk("z-mask"), cap = mk("z-cap"), tag = mk("z-tag"), cur = mk("z-cur");
  cur.innerHTML = '<svg viewBox="0 0 24 24" width="44" height="44"><path d="M3 2l7 19 2.6-7.6L20 11z" fill="#fff" stroke="#111" stroke-width="1.5" stroke-linejoin="round"/></svg>';
  let S = {s: 1, tx: 0, ty: 0};
  window.__z = {
    // zoom so element sel fills the box (cx,cy,maxw,maxh) in screen px
    to(sel, o) {
      o = Object.assign({cx: 960, cy: 590, maxw: 1660, maxh: 780, max: 2.4, pad: 14, mask: true}, o || {});
      const el = typeof sel === "string" ? document.querySelector(sel) : sel; if (!el) return false;
      const b = el.getBoundingClientRect();
      // untransformed rect
      const x = (b.left - S.tx) / S.s, y = (b.top - S.ty) / S.s, w = b.width / S.s, h = b.height / S.s;
      const s = Math.min(o.maxw / (w + 2 * o.pad), o.maxh / (h + 2 * o.pad), o.max);
      const tx = o.cx - (x + w / 2) * s, ty = o.cy - (y + h / 2) * s;
      S = {s, tx, ty};
      document.body.style.transform = `translate(${tx}px,${ty}px) scale(${s})`;
      Object.assign(mask.style, {left: (o.cx - (w / 2 + o.pad) * s) + "px", top: (o.cy - (h / 2 + o.pad) * s) + "px",
        width: ((w + 2 * o.pad) * s) + "px", height: ((h + 2 * o.pad) * s) + "px"});
      mask.classList.toggle("on", !!o.mask);
      return true;
    },
    reset() { S = {s: 1, tx: 0, ty: 0}; document.body.style.transform = ""; mask.classList.remove("on"); },
    cap(t) { if (t) { cap.innerHTML = `<span>${t}</span>`; cap.classList.add("on"); } else cap.classList.remove("on"); },
    tag(t) { if (t) { tag.textContent = t; tag.classList.add("on"); } else tag.classList.remove("on"); },
    // screen position of an element's center (after transform)
    pos(sel) { const el = typeof sel === "string" ? document.querySelector(sel) : sel; if (!el) return null;
      const b = el.getBoundingClientRect(); return [b.left + b.width / 2, b.top + b.height / 2]; },
    cursorTo(x, y) { cur.classList.add("on"); cur.style.left = x + "px"; cur.style.top = y + "px"; },
    hideCursor() { cur.classList.remove("on"); },
    ring(x, y) { const r = document.createElement("div"); r.className = "z-ring"; r.style.left = x + "px"; r.style.top = y + "px";
      document.documentElement.appendChild(r); requestAnimationFrame(() => { r.style.transform = "translate(-50%,-50%) scale(3.4)"; r.style.opacity = "0"; });
      setTimeout(() => r.remove(), 700); },
    dismissAll() { document.querySelectorAll('#cards [data-dismiss]').forEach(b => b.click());
      const a = document.getElementById('alert-dismiss'); if (a && a.offsetParent) a.click(); },
  };
})();
