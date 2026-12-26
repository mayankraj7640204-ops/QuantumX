// Warm up artwork before it enters the viewport, without competing with the hero.
const deferred = [...document.querySelectorAll('[data-lazy-background], [data-lazy-href]')];
const reveal = (node) => {
  if (node.dataset.lazyHref) node.setAttribute('href', node.dataset.lazyHref);
  node.classList.add('is-media-ready');
};
if ('IntersectionObserver' in window) {
  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      reveal(entry.target);
      observer.unobserve(entry.target);
    });
  }, { rootMargin: '1200px 0px' });
  deferred.forEach((node) => observer.observe(node));
} else deferred.forEach(reveal);

// Match the original 2880 × 1620 noise scale with a reusable 512 px sample.
const noise = document.querySelector('.privacy-background-slot');
if (noise && 'ResizeObserver' in window) {
  new ResizeObserver(([entry]) => {
    const { width, height } = entry.contentRect;
    noise.style.setProperty('--noise-tile-size', `${512 * Math.max(width / 2880, height / 1620)}px`);
  }).observe(noise);
}
