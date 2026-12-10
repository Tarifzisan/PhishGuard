// Animates the risk score bar using the data-score attribute.
// Uses the CSSOM (element.style), which is allowed by the strict CSP.

document.addEventListener("DOMContentLoaded", () => {

    document.querySelectorAll(".score-fill").forEach((bar) => {

        const raw = Number.parseFloat(bar.dataset.score);

        const score = Number.isFinite(raw)
            ? Math.min(100, Math.max(0, raw))
            : 0;

        requestAnimationFrame(() => {
            bar.style.width = `${score}%`;
        });

    });

});
