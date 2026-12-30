'use strict';
// Détecteur d'anomalies en flux : moyenne mobile exponentielle (EWMA) + z-score.
// Non supervisé, en ligne, sans données d'entraînement. Créé par Sabir MGALLES.
class Detector {
  constructor({ alpha = 0.15, warmup = 12, thr = 3.5, confirm = 2, floor = 0.02 } = {}) {
    Object.assign(this, { alpha, warmup, thr, confirm, floor }); this.s = {};
  }
  update(key, x) {
    const st = this.s[key] || (this.s[key] = { n: 0, mean: x, var: 0, hits: 0 });
    st.n++;
    let z = 0;
    if (st.n > this.warmup) {
      const sd = Math.max(Math.sqrt(st.var), Math.abs(st.mean) * this.floor, 1e-9);
      z = (x - st.mean) / sd;
    }
    const out = Math.abs(z) > this.thr;
    st.hits = out ? st.hits + 1 : 0;
    if (!out) { const d = x - st.mean; st.mean += this.alpha * d; st.var = (1 - this.alpha) * (st.var + this.alpha * d * d); }
    else if (st.hits >= 20) { st.mean = x; st.var = 0; st.hits = 0; } // changement de régime durable : on s'adapte
    return { z, hits: st.hits, anomaly: st.hits >= this.confirm };
  }
}
module.exports = { Detector };
