import { generateKeyPair, signPackage, verifyPackageFull } from './crypto/pqcEngine.js';
import { getSupabaseClient } from './lib/supabaseClient.js';

// === Auth Gate for Homepage Features & CTAs ===
(async () => {
  const sb = getSupabaseClient();
  let isAuthed = false;
  if (sb) {
    try {
      const { data } = await sb.auth.getSession();
      isAuthed = Boolean(data?.session?.user);
    } catch {}
  }

  const navAuthLabel = document.querySelector('[data-nav-auth-label]');
  if (navAuthLabel && isAuthed) {
    navAuthLabel.textContent = 'Dashboard';
  }

  document.querySelectorAll('[data-auth-route]').forEach((el) => {
    const route = el.dataset.authRoute || '/dashboard';
    el.setAttribute('href', isAuthed ? `./app.html#${route}` : `./auth.html?redirect=${encodeURIComponent(route)}`);
    el.addEventListener('click', async (event) => {
      event.preventDefault();
      let authedNow = isAuthed;
      if (sb) {
        try {
          const { data } = await sb.auth.getSession();
          authedNow = Boolean(data?.session?.user);
        } catch {}
      }
      window.location.href = authedNow
        ? `./app.html#${route}`
        : `./auth.html?redirect=${encodeURIComponent(route)}`;
    });
  });
})();

// === 0. Deferred media warmup & privacy noise scaling (from deferred-media.js) ===
const deferred = [...document.querySelectorAll('[data-lazy-background], [data-lazy-href]')];
const revealDeferred = (node) => {
  if (node.dataset.lazyHref) node.setAttribute('href', node.dataset.lazyHref);
  node.classList.add('is-media-ready');
};
if ('IntersectionObserver' in window) {
  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      revealDeferred(entry.target);
      observer.unobserve(entry.target);
    });
  }, { rootMargin: '1200px 0px' });
  deferred.forEach((node) => observer.observe(node));
} else {
  deferred.forEach(revealDeferred);
}

const noise = document.querySelector('.privacy-background-slot');
if (noise && 'ResizeObserver' in window) {
  new ResizeObserver(([entry]) => {
    const { width, height } = entry.contentRect;
    noise.style.setProperty('--noise-tile-size', `${512 * Math.max(width / 2880, height / 1620)}px`);
  }).observe(noise);
}

// === 1. Live Interactive Cryptora PQC Preview inside #product ===
const stageRoot = document.querySelector('[data-cryptora-stage]');
if (stageRoot) {
  const statusBadge = stageRoot.querySelector('[data-stage-status]');
  const msgEl = stageRoot.querySelector('[data-stage-msg]');
  const subEl = stageRoot.querySelector('[data-stage-sub]');
  const hashEl = stageRoot.querySelector('[data-stage-hash]');
  const sigEl = stageRoot.querySelector('[data-stage-sig]');
  const timeEl = stageRoot.querySelector('[data-stage-time]');
  const sizeEl = stageRoot.querySelector('[data-stage-size]');
  const chkRev = stageRoot.querySelector('[data-stage-chk-rev]');
  const chkHash = stageRoot.querySelector('[data-stage-chk-hash]');
  const chkSig = stageRoot.querySelector('[data-stage-chk-sig]');
  const btnAuth = stageRoot.querySelector('[data-stage-btn="authentic"]');
  const btnTamper = stageRoot.querySelector('[data-stage-btn="tamper"]');
  const btnForge = stageRoot.querySelector('[data-stage-btn="forge"]');

  const samplePackageText = 'nexora-hkbkce-release-v2.4.0\nbinary=sha3-256:verified-build\npublisher=QuantumSeal';
  const originalBytes = new TextEncoder().encode(samplePackageText);
  let demoKeyPair = null;
  let demoBundle = null;

  const initDemo = async () => {
    demoKeyPair = await generateKeyPair('ML-DSA-65', 'QuantumSeal-Demo-2026');
    demoBundle = await signPackage({
      fileName: 'nexora-cli-v2.4.tar.gz',
      fileBytes: originalBytes,
      packageName: 'nexora-cli',
      version: '2.4.0',
      keyPair: demoKeyPair
    });
    await renderStageCheck('authentic');
  };

  const renderStageCheck = async (mode) => {
    if (!demoBundle) return;
    let bytesToVerify = originalBytes;
    let bundleToVerify = demoBundle;

    if (mode === 'tamper') {
      bytesToVerify = new Uint8Array(originalBytes);
      bytesToVerify[bytesToVerify.length - 1] ^= 0x01; // flip 1 bit
    } else if (mode === 'forge') {
      const flippedSig = demoBundle.signature.slice(0, -2) + (demoBundle.signature.endsWith('ff') ? '00' : 'ff');
      bundleToVerify = { ...demoBundle, signature: flippedSig };
    }

    const res = await verifyPackageFull({ fileBytes: bytesToVerify, manifest: bundleToVerify });

    statusBadge.className = 'cryptora-stage-status-badge ' + (
      res.verdict === 'AUTHENTIC' ? 'is-authentic' : res.verdict === 'MODIFIED' ? 'is-tampered' : 'is-invalid'
    );
    statusBadge.textContent =
      res.verdict === 'AUTHENTIC'
        ? '● AUTHENTIC · ML-DSA-65'
        : res.verdict === 'MODIFIED'
          ? '▲ MODIFIED · 1-BIT TAMPERED'
          : '✕ INVALID SIGNATURE';

    msgEl.textContent = res.verdict;
    subEl.textContent = res.explanation;
    hashEl.textContent = `SHA3-256: ${res.actualFileHash.slice(0, 36)}…`;
    sigEl.textContent = `ML-DSA-65 (${demoBundle.signatureBytes} B): ${bundleToVerify.signature.slice(0, 32)}…`;
    timeEl.textContent = `${res.verifyMs} ms`;
    sizeEl.textContent = `${demoBundle.signatureBytes.toLocaleString()} B`;

    const hashMatched = res.actualFileHash === demoBundle.fileHash && bytesToVerify.length === demoBundle.fileSize;
    const sigMatched = res.verdict !== 'INVALID SIGNATURE';
    if (chkRev && chkHash && chkSig) {
      chkRev.textContent = res.verdict === 'REVOKED KEY' ? '✕ Revoked' : '● Clean';
      chkRev.classList.toggle('is-fail', res.verdict === 'REVOKED KEY');
      chkHash.textContent = hashMatched ? '● Match' : '✕ Mismatch';
      chkHash.classList.toggle('is-fail', !hashMatched);
      chkSig.textContent = sigMatched ? '● Valid' : '✕ Rejected';
      chkSig.classList.toggle('is-fail', !sigMatched);
    }
  };

  initDemo();
  btnAuth?.addEventListener('click', () => renderStageCheck('authentic'));
  btnTamper?.addEventListener('click', () => renderStageCheck('tamper'));
  btnForge?.addEventListener('click', () => renderStageCheck('forge'));
}

// === 2. Exact Kerny Scroll & Interactive Section Behaviors ===
const analystCard = document.querySelector('.feature-card--analyst');
const motionPreference = window.matchMedia('(prefers-reduced-motion: no-preference)');
const managedLoopingVideos = [...document.querySelectorAll('[data-managed-looping-video]')];
const siteNav = document.querySelector('.site-nav');
const scrollSurface = document.querySelector('main');
const isSafari = /Safari\//.test(navigator.userAgent)
  && !/(?:Chrome|Chromium|CriOS|Edg|OPR|FxiOS)\//.test(navigator.userAgent);
const featureCardsContainer = document.querySelector('.features-cards');
const featureCards = [...document.querySelectorAll('.feature-card')];
const featureStackTriggers = [...document.querySelectorAll('.feature-stack-trigger')];
const stackedFeaturesMedia = window.matchMedia([
  '(min-width: 1025px)',
  '(hover: hover)',
  '(pointer: fine)',
  '(prefers-reduced-motion: no-preference)'
].join(' and '));
const sectionHeadings = [...document.querySelectorAll([
  '.hero-title',
  '.problem-title',
  '.features-title',
  '.getting-started-title',
  '.privacy-message',
  '.teammate-heading',
  '.pricing-title',
  '.faq-title',
  '.closing-title'
].join(','))];

const heroMascot = document.querySelector('.hero-mascot');
if (heroMascot && motionPreference.matches && 'IntersectionObserver' in window) {
  const heroMascotObserver = new IntersectionObserver(([entry]) => {
    heroMascot.classList.toggle('is-visible', entry.isIntersecting);
  }, { threshold: 0 });
  heroMascotObserver.observe(heroMascot);
  motionPreference.addEventListener('change', () => {
    if (!motionPreference.matches) {
      heroMascotObserver.disconnect();
      heroMascot.classList.remove('is-visible');
    }
  });
}

if (typeof window.Lenis === 'function') {
  new window.Lenis({
    autoRaf: true,
    eventsTarget: scrollSurface || window,
    lerp: isSafari ? 0.16 : 0.12,
    smoothWheel: true,
    syncTouch: false,
    anchors: {
      offset: -88
    },
    stopInertiaOnNavigate: true,
    respectReducedMotion: true
  });
}

const prepareLoopingVideo = (video) => {
  if (video.dataset.poster && !video.hasAttribute('poster')) video.poster = video.dataset.poster;
  if (!motionPreference.matches || video.dataset.sourcesReady) return;
  video.querySelectorAll('source[data-src]').forEach((source) => { source.src = source.dataset.src; });
  video.dataset.sourcesReady = 'true';
  video.preload = 'metadata';
  video.load();
};
if ('IntersectionObserver' in window) {
  const videoWarmupObserver = new IntersectionObserver((entries, observer) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      prepareLoopingVideo(entry.target);
      observer.unobserve(entry.target);
    });
  }, { rootMargin: '800px 0px' });
  managedLoopingVideos.forEach((video) => videoWarmupObserver.observe(video));
}

managedLoopingVideos.forEach((video) => {
  let isVisible = !('IntersectionObserver' in window);

  const syncPlayback = () => {
    const shouldPlay = motionPreference.matches && isVisible && !document.hidden;
    if (shouldPlay) {
      prepareLoopingVideo(video);
      video.play().catch(() => {});
      return;
    }
    video.pause();
    if (!motionPreference.matches && video.readyState > 0) {
      video.currentTime = 0;
    }
  };

  if ('IntersectionObserver' in window) {
    const videoObserver = new IntersectionObserver(([entry]) => {
      isVisible = entry.isIntersecting;
      syncPlayback();
    }, { threshold: 0.05 });
    videoObserver.observe(video);
  }

  motionPreference.addEventListener('change', syncPlayback);
  document.addEventListener('visibilitychange', syncPlayback);
  syncPlayback();
});

if (siteNav) {
  const fullNavMedia = window.matchMedia('(min-width: 601px)');
  const mobileNavMedia = window.matchMedia('(max-width: 600px)');
  const menuToggle = siteNav.querySelector('.nav-menu-toggle');
  let navThemeFrame = 0;

  const updateNavTheme = () => {
    if (siteNav.classList.contains('is-menu-open')) {
      siteNav.classList.toggle('is-scrolled', window.scrollY > 12);
      siteNav.classList.remove('is-over-dark');
      navThemeFrame = 0;
      return;
    }
    const darkNavSurfaceSelector = fullNavMedia.matches
      ? '.features-section, .closing-section'
      : '.product-preview, .features-section, .closing-section';
    const navBounds = siteNav.getBoundingClientRect();
    const sampleY = Math.min(
      window.innerHeight - 1,
      Math.max(0, navBounds.top + (navBounds.height / 2))
    );
    const isOverDarkSurface = [...document.querySelectorAll(darkNavSurfaceSelector)]
      .some((section) => {
        const bounds = section.getBoundingClientRect();
        return bounds.top <= sampleY && bounds.bottom >= sampleY;
      });

    siteNav.classList.toggle('is-scrolled', window.scrollY > 12);
    siteNav.classList.toggle('is-over-dark', isOverDarkSurface);
    navThemeFrame = 0;
  };

  const requestNavThemeUpdate = () => {
    if (navThemeFrame) return;
    navThemeFrame = requestAnimationFrame(updateNavTheme);
  };

  const setMobileMenuOpen = (open, restoreFocus = false) => {
    const isOpen = Boolean(open && mobileNavMedia.matches);
    siteNav.classList.toggle('is-menu-open', isOpen);
    menuToggle.setAttribute('aria-expanded', String(isOpen));
    menuToggle.setAttribute('aria-label', isOpen ? 'Close menu' : 'Open menu');
    if (isOpen) siteNav.classList.remove('is-over-dark');
    else requestNavThemeUpdate();
    if (restoreFocus && mobileNavMedia.matches) menuToggle.focus({ preventScroll: true });
  };

  menuToggle.addEventListener('click', () => {
    setMobileMenuOpen(!siteNav.classList.contains('is-menu-open'));
  });
  siteNav.addEventListener('click', (event) => {
    if (event.target.closest('a')) setMobileMenuOpen(false);
  });
  document.addEventListener('pointerdown', (event) => {
    if (!siteNav.contains(event.target) && siteNav.classList.contains('is-menu-open')) {
      setMobileMenuOpen(false);
    }
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && siteNav.classList.contains('is-menu-open')) {
      event.preventDefault();
      setMobileMenuOpen(false, true);
    }
  });
  mobileNavMedia.addEventListener('change', () => setMobileMenuOpen(false));

  updateNavTheme();
  window.addEventListener('scroll', requestNavThemeUpdate, { passive: true });
  window.addEventListener('resize', requestNavThemeUpdate);
}

const problemCards = [...document.querySelectorAll('.problem-card')];
if (problemCards.length && motionPreference.matches && 'IntersectionObserver' in window) {
  let nextProblemReveal = 0;
  problemCards.forEach((card) => card.classList.add('is-motion-ready'));

  const problemMotionObserver = new IntersectionObserver((entries, observer) => {
    const enteringCards = entries
      .filter((entry) => entry.isIntersecting)
      .sort((a, b) => problemCards.indexOf(a.target) - problemCards.indexOf(b.target));

    enteringCards.forEach(({ target: card }) => {
      const now = performance.now();
      const startsAt = Math.max(now, nextProblemReveal);
      card.style.setProperty('--problem-delay', `${startsAt - now}ms`);
      card.classList.add('is-revealed');
      nextProblemReveal = startsAt + 350;
      observer.unobserve(card);
    });
  }, { threshold: 0.15, rootMargin: '0px 0px -4% 0px' });

  problemCards.forEach((card) => problemMotionObserver.observe(card));
  motionPreference.addEventListener('change', () => {
    if (!motionPreference.matches) {
      problemMotionObserver.disconnect();
      problemCards.forEach((card) => card.classList.remove('is-motion-ready', 'is-revealed'));
    }
  });
}

if (sectionHeadings.length && motionPreference.matches && 'IntersectionObserver' in window) {
  document.documentElement.classList.add('heading-motion-enabled');

  const wrapHeadingWords = (heading) => {
    const textNodes = [];
    const walker = document.createTreeWalker(
      heading,
      NodeFilter.SHOW_TEXT,
      {
        acceptNode: (node) => {
          if (!node.textContent.trim()) return NodeFilter.FILTER_REJECT;
          if (node.parentElement.closest('[aria-hidden="true"], .speech-bubble')) {
            return NodeFilter.FILTER_REJECT;
          }
          return NodeFilter.FILTER_ACCEPT;
        }
      }
    );

    while (walker.nextNode()) textNodes.push(walker.currentNode);

    let wordIndex = 0;
    textNodes.forEach((textNode) => {
      const normalized = textNode.textContent.replace(/\s+/g, ' ');
      const fragment = document.createDocumentFragment();
      const leadingWhitespace = normalized.match(/^\s+/)?.[0] || '';
      const words = normalized.match(/\S+\s*/g) || [];

      if (leadingWhitespace) fragment.append(leadingWhitespace);

      words.forEach((word) => {
        const wordElement = document.createElement('span');
        wordElement.className = 'heading-reveal-word';
        wordElement.style.setProperty('--word-delay', `${wordIndex * 55}ms`);
        wordElement.textContent = word;
        fragment.append(wordElement);
        wordIndex += 1;
      });

      textNode.replaceWith(fragment);
    });

    if (heading.classList.contains('hero-title')) {
      const headingWords = [...heading.querySelectorAll('.heading-reveal-word')];
      const mascotStep = heading.querySelectorAll('.title-prefix .heading-reveal-word').length;
      const stagger = 55;

      headingWords.slice(mascotStep).forEach((word, index) => {
        word.style.setProperty('--word-delay', `${(mascotStep + index + 1) * stagger}ms`);
      });

      heading.style.setProperty('--hero-mascot-delay', `${mascotStep * stagger}ms`);
      heading.style.setProperty('--hero-title-last-word-delay', `${headingWords.length * stagger}ms`);
    }

    heading.classList.add('heading-reveal');
  };

  sectionHeadings.forEach(wrapHeadingWords);

  const headingMotionObserver = new IntersectionObserver((entries, observer) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      entry.target.classList.add('is-heading-visible');
      observer.unobserve(entry.target);
    });
  }, {
    threshold: 0.01,
    rootMargin: '0px 0px -8% 0px'
  });

  sectionHeadings.forEach((heading) => headingMotionObserver.observe(heading));

  requestAnimationFrame(() => {
    sectionHeadings.forEach((heading) => {
      const bounds = heading.getBoundingClientRect();
      if (bounds.bottom > 0 && bounds.top < window.innerHeight * 0.92) {
        heading.classList.add('is-heading-visible');
        headingMotionObserver.unobserve(heading);
      }
    });
  });
}

if (featureCardsContainer && featureCards.length > 1 && 'IntersectionObserver' in window) {
  let featureActivationObserver;

  const activateFeatureCard = (index) => {
    const card = featureCards[index];
    if (!card || card.classList.contains('is-stack-centered')) return;
    card.classList.add('is-stack-centered');
    card.dispatchEvent(new CustomEvent('featurecardcentered'));
  };

  const setupFeatureActivationObserver = () => {
    featureActivationObserver?.disconnect();
    if (!motionPreference.matches) return;

    const activationTargets = stackedFeaturesMedia.matches
      ? featureStackTriggers
      : featureCards;
    featureActivationObserver = new IntersectionObserver((entries, observer) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        const index = entry.target.matches('.feature-stack-trigger')
          ? Number(entry.target.dataset.featureCardIndex)
          : featureCards.indexOf(entry.target);
        activateFeatureCard(index);
        observer.unobserve(entry.target);
      });
    }, { threshold: 0, rootMargin: '-35% 0px -35% 0px' });

    activationTargets.forEach((target, index) => {
      const bounds = target.getBoundingClientRect();
      if (bounds.top < window.innerHeight * 0.65) activateFeatureCard(index);
      else featureActivationObserver.observe(target);
    });
  };

  setupFeatureActivationObserver();
  stackedFeaturesMedia.addEventListener('change', setupFeatureActivationObserver);
  motionPreference.addEventListener('change', setupFeatureActivationObserver);
}

if (analystCard && 'IntersectionObserver' in window && motionPreference.matches) {
  document.documentElement.classList.add('motion-enabled');

  const finishAnalystMotion = (event) => {
    if (event.propertyName !== 'stroke-dashoffset'
      || !event.target.matches('.analyst-chart-line')
      || !motionPreference.matches) return;
    analystCard.classList.add('is-motion-complete');
    analystCard.removeEventListener('transitionend', finishAnalystMotion);
  };
  analystCard.addEventListener('transitionend', finishAnalystMotion);

  let analystRecommendationTimer;
  const startAnalystMotion = () => {
    analystCard.classList.add('is-in-view');
    analystRecommendationTimer = window.setTimeout(() => {
      analystCard.classList.add('is-recommendation-visible');
    }, 900);
  };

  const analystVisibilityObserver = new IntersectionObserver(([entry]) => {
    analystCard.classList.toggle('is-visible', entry.isIntersecting);
  }, { threshold: [0] });

  const analystMotionObserver = new IntersectionObserver((entries, observer) => {
    if (!entries.some((entry) => entry.isIntersecting)) return;
    startAnalystMotion();
    observer.disconnect();
  }, { threshold: 0, rootMargin: '0px 0px -8% 0px' });

  analystMotionObserver.observe(analystCard.querySelector('.analyst-issue-card') || analystCard);
  analystVisibilityObserver.observe(analystCard);
  motionPreference.addEventListener('change', () => {
    if (!motionPreference.matches) {
      window.clearTimeout(analystRecommendationTimer);
      analystCard.removeEventListener('transitionend', finishAnalystMotion);
      analystMotionObserver.disconnect();
      document.documentElement.classList.remove('motion-enabled');
    }
  });

  const updateMotionVisibility = () => {
    document.documentElement.classList.toggle('page-hidden', document.hidden);
  };

  updateMotionVisibility();
  document.addEventListener('visibilitychange', updateMotionVisibility);
}

// === 3. Interactive PQC Benchmark Chart Card (exact analytics-demo UI) ===
const analyticsDemo = document.querySelector('[data-analytics-demo]');

if (analyticsDemo && motionPreference.matches && 'IntersectionObserver' in window) {
  analyticsDemo.classList.add('is-motion-ready');

  const analyticsMotionObserver = new IntersectionObserver((entries, observer) => {
    if (!entries.some((entry) => entry.isIntersecting)) return;
    analyticsDemo.classList.add('is-in-view');
    observer.disconnect();
  }, { threshold: 0, rootMargin: '0px 0px -8% 0px' });

  analyticsMotionObserver.observe(analyticsDemo);
  motionPreference.addEventListener('change', () => {
    if (!motionPreference.matches) {
      analyticsMotionObserver.disconnect();
      analyticsDemo.classList.remove('is-motion-ready');
    }
  });
}

if (analyticsDemo) {
  const analyticsTabs = [...analyticsDemo.querySelectorAll('[data-analytics-metric]')];
  const analyticsPanel = analyticsDemo.querySelector('#analytics-chart-panel');
  const analyticsChart = analyticsDemo.querySelector('[data-analytics-chart]');
  const analyticsBars = analyticsDemo.querySelector('[data-analytics-bars]');
  const analyticsTooltipLabel = analyticsDemo.querySelector('[data-analytics-tooltip-label]');
  const analyticsTooltipTime = analyticsDemo.querySelector('[data-analytics-tooltip-time]');
  const analyticsTooltipValue = analyticsDemo.querySelector('[data-analytics-tooltip-value]');
  const analyticsLive = analyticsDemo.querySelector('[data-analytics-live]');
  const batchRuns = ['Pkg #1', 'Pkg #2', 'Pkg #3', 'Pkg #4', 'Pkg #5', 'Pkg #6', 'Pkg #7', 'Pkg #8', 'Pkg #9', 'Pkg #10', 'Pkg #11', 'Pkg #12', 'Pkg #13', 'Pkg #14', 'Pkg #15', 'Pkg #16'];
  const analyticsData = {
    users: {
      label: 'ML-DSA-65 Verify (ms)',
      heights: [42, 46, 44, 51, 45, 48, 43, 47, 38, 46, 52, 44, 41, 45, 43, 46],
      values: [0.84, 0.92, 0.88, 1.02, 0.90, 0.96, 0.86, 0.94, 0.76, 0.92, 1.04, 0.88, 0.82, 0.90, 0.86, 0.92],
      format: (value) => `${value.toFixed(2)} ms`
    },
    sessions: {
      label: 'ML-DSA-65 Sign (ms)',
      heights: [58, 66, 61, 78, 64, 71, 56, 63, 48, 69, 75, 60, 54, 65, 59, 64],
      values: [1.45, 1.65, 1.52, 1.95, 1.60, 1.78, 1.40, 1.58, 1.20, 1.72, 1.88, 1.50, 1.35, 1.62, 1.48, 1.60],
      format: (value) => `${value.toFixed(2)} ms`
    },
    pages: {
      label: 'Sig Size (KB)',
      heights: [52, 52, 52, 71, 71, 71, 96, 96, 96, 71, 71, 71, 52, 71, 96, 71],
      values: [2.42, 2.42, 2.42, 3.31, 3.31, 3.31, 4.63, 4.63, 4.63, 3.31, 3.31, 3.31, 2.42, 3.31, 4.63, 3.31],
      format: (value) => `${value.toFixed(2)} KB`,
      showPeakShare: false
    },
    bounce: {
      label: 'Tamper Catch Rate',
      heights: [100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100],
      values: [100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100],
      format: (value) => `${value}%`,
      showPeakShare: false
    }
  };
  const analyticsCompactLayout = window.matchMedia('(max-width: 1024px), (any-pointer: coarse) and (max-width: 1366px)');
  const compactUsers = {
    ...analyticsData.users,
    heights: [42, 46, 44, 51, 45, 48, 43, 47, 38, 46, 52, 44, 41],
    values: [0.84, 0.92, 0.88, 1.02, 0.90, 0.96, 0.86, 0.94, 0.76, 0.92, 1.04, 0.88, 0.82],
    times: batchRuns.slice(0, 13)
  };
  const getAnalyticsDataset = (metric) => analyticsCompactLayout.matches && metric === 'users'
    ? compactUsers
    : analyticsData[metric];
  let analyticsMetric = 'users';
  let analyticsSelectedIndex = 8;

  const renderAnalyticsBars = () => {
    const dataset = getAnalyticsDataset(analyticsMetric);
    analyticsBars.innerHTML = dataset.heights.map((height) => (
      `<span class="analytics-chart-bar" style="--bar-height: ${height}%"></span>`
    )).join('');
  };

  const updateAnalyticsPoint = (index, announce = false) => {
    const dataset = getAnalyticsDataset(analyticsMetric);
    const safeIndex = Math.max(0, Math.min(dataset.heights.length - 1, index));
    const bars = [...analyticsBars.children];
    const x = ((safeIndex + 0.5) / dataset.heights.length) * 100;
    const time = (dataset.times || batchRuns)[safeIndex];
    const value = dataset.format(dataset.values[safeIndex]);
    const share = dataset.heights[safeIndex];
    const valueWithContext = dataset.showPeakShare === false
      ? value
      : `${value} (${share}% of scale)`;

    analyticsChart.classList.add('has-active-point');
    bars.forEach((bar, barIndex) => bar.classList.toggle('is-active', barIndex === safeIndex));
    analyticsChart.style.setProperty('--guide-x', `${x}%`);
    analyticsChart.style.setProperty('--tooltip-x', `${x}%`);
    analyticsChart.style.setProperty('--tooltip-y', `${share}%`);
    analyticsTooltipLabel.textContent = dataset.label;
    analyticsTooltipTime.textContent = `Batch ${time}`;
    analyticsTooltipValue.textContent = valueWithContext;

    const accessibleValue = `${dataset.label} chart. Batch ${time}: ${valueWithContext}.`;
    analyticsChart.setAttribute('aria-label', accessibleValue);
    if (announce) analyticsLive.textContent = accessibleValue;
  };

  const clearAnalyticsPoint = () => {
    const dataset = getAnalyticsDataset(analyticsMetric);
    analyticsChart.classList.remove('has-active-point');
    [...analyticsBars.children].forEach((bar) => bar.classList.remove('is-active'));
    analyticsChart.setAttribute('aria-label', `${dataset.label} chart. Move pointer or use arrow keys to inspect.`);
  };

  const selectAnalyticsMetric = (metric, shouldFocus = false) => {
    if (!analyticsData[metric]) return;
    analyticsMetric = metric;
    analyticsSelectedIndex = 8;

    analyticsTabs.forEach((tab) => {
      const isActive = tab.dataset.analyticsMetric === metric;
      tab.classList.toggle('is-active', isActive);
      tab.setAttribute('aria-selected', `${isActive}`);
      tab.tabIndex = isActive ? 0 : -1;
      if (isActive) {
        analyticsPanel.setAttribute('aria-labelledby', tab.id);
        if (shouldFocus) tab.focus();
      }
    });

    renderAnalyticsBars();
    clearAnalyticsPoint();
    analyticsLive.textContent = `${analyticsData[metric].label} chart selected.`;
  };

  analyticsTabs.forEach((tab) => {
    tab.addEventListener('click', () => selectAnalyticsMetric(tab.dataset.analyticsMetric));
    tab.addEventListener('keydown', (event) => {
      if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
      event.preventDefault();
      const visibleTabs = analyticsTabs.filter((item) => item.getClientRects().length);
      const visibleIndex = visibleTabs.indexOf(tab);
      let nextIndex = visibleIndex;
      if (event.key === 'ArrowLeft') nextIndex = (visibleIndex - 1 + visibleTabs.length) % visibleTabs.length;
      if (event.key === 'ArrowRight') nextIndex = (visibleIndex + 1) % visibleTabs.length;
      if (event.key === 'Home') nextIndex = 0;
      if (event.key === 'End') nextIndex = visibleTabs.length - 1;
      selectAnalyticsMetric(visibleTabs[nextIndex].dataset.analyticsMetric, true);
    });
  });

  analyticsChart.addEventListener('pointermove', (event) => {
    const bounds = analyticsChart.getBoundingClientRect();
    const ratio = Math.max(0, Math.min(0.9999, (event.clientX - bounds.left) / bounds.width));
    const index = Math.floor(ratio * getAnalyticsDataset(analyticsMetric).heights.length);
    updateAnalyticsPoint(index);
  });

  analyticsChart.addEventListener('pointerleave', clearAnalyticsPoint);
  analyticsChart.addEventListener('click', (event) => {
    const bounds = analyticsChart.getBoundingClientRect();
    const ratio = Math.max(0, Math.min(0.9999, (event.clientX - bounds.left) / bounds.width));
    analyticsSelectedIndex = Math.floor(ratio * getAnalyticsDataset(analyticsMetric).heights.length);
    updateAnalyticsPoint(analyticsSelectedIndex, true);
  });

  analyticsChart.addEventListener('blur', clearAnalyticsPoint);
  analyticsChart.addEventListener('keydown', (event) => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const lastIndex = getAnalyticsDataset(analyticsMetric).heights.length - 1;
    if (event.key === 'ArrowLeft') analyticsSelectedIndex = Math.max(0, analyticsSelectedIndex - 1);
    if (event.key === 'ArrowRight') analyticsSelectedIndex = Math.min(lastIndex, analyticsSelectedIndex + 1);
    if (event.key === 'Home') analyticsSelectedIndex = 0;
    if (event.key === 'End') analyticsSelectedIndex = lastIndex;
    updateAnalyticsPoint(analyticsSelectedIndex, true);
  });

  analyticsCompactLayout.addEventListener('change', () => {
    selectAnalyticsMetric(analyticsCompactLayout.matches && analyticsMetric === 'pages' ? 'users' : analyticsMetric);
  });

  renderAnalyticsBars();
  clearAnalyticsPoint();
}

const testingCard = document.querySelector('.feature-card--testing');
if (testingCard && motionPreference.matches) {
  const testingValues = [...testingCard.querySelectorAll('[data-testing-value]')];
  let testingAnimationStarted = false;

  testingCard.classList.add('is-motion-ready');
  testingValues.forEach((value) => { value.textContent = '0.0%'; });

  const animateTestingValue = (element, target, duration) => new Promise((resolve) => {
    const startTime = performance.now();
    const updateValue = (currentTime) => {
      const progress = Math.min(1, (currentTime - startTime) / duration);
      const easedProgress = 1 - Math.pow(1 - progress, 4);
      element.textContent = `${(target * easedProgress).toFixed(1)}%`;
      if (progress < 1) {
        requestAnimationFrame(updateValue);
        return;
      }
      resolve();
    };
    requestAnimationFrame(updateValue);
  });

  const startTestingMotion = () => {
    if (testingAnimationStarted) return;
    testingAnimationStarted = true;
    testingCard.classList.add('is-in-view');

    Promise.all(testingValues.map((value) => (
      animateTestingValue(value, Number(value.dataset.testingValue), 1050)
    ))).then(() => {
      testingCard.classList.add('is-testing-complete');
    });
  };

  testingCard.addEventListener('featurecardcentered', startTestingMotion, { once: true });
  if (testingCard.classList.contains('is-stack-centered')) startTestingMotion();
}

const faqTrack = document.querySelector('[data-faq-track]');
const faqPrevious = document.querySelector('[data-faq-previous]');
const faqNext = document.querySelector('[data-faq-next]');
if (faqTrack && faqPrevious && faqNext) {
  const faqCards = [...faqTrack.children];
  let faqPosition = 0;

  const getFaqMaxPosition = () => Math.max(0, faqCards.length
    - Math.max(1, Math.round(faqTrack.parentElement.offsetWidth / faqCards[0].offsetWidth)));

  const updateFaqCarousel = () => {
    faqTrack.style.setProperty('--faq-position', faqPosition);
  };

  faqPrevious.addEventListener('click', () => {
    const faqMaxPosition = getFaqMaxPosition();
    faqPosition = faqPosition === 0 ? faqMaxPosition : faqPosition - 1;
    updateFaqCarousel();
  });

  faqNext.addEventListener('click', () => {
    const faqMaxPosition = getFaqMaxPosition();
    faqPosition = faqPosition === faqMaxPosition ? 0 : faqPosition + 1;
    updateFaqCarousel();
  });

  window.addEventListener('resize', () => {
    faqPosition = Math.min(faqPosition, getFaqMaxPosition());
    updateFaqCarousel();
  });
}

const heatmapCard = document.querySelector('.feature-card--heatmaps');
if (heatmapCard) {
  const heatmapBenefitIcon = heatmapCard.querySelector('.heatmaps-card-benefit-icon');
  if (heatmapBenefitIcon && motionPreference.matches && 'IntersectionObserver' in window) {
    heatmapBenefitIcon.classList.add('is-motion-ready');
    const heatmapClickObserver = new IntersectionObserver((entries, observer) => {
      if (!entries.some((entry) => entry.isIntersecting && entry.intersectionRatio >= 1)) return;
      heatmapBenefitIcon.classList.add('is-clicked');
      observer.disconnect();
    }, { threshold: 1 });
    heatmapClickObserver.observe(heatmapCard);
    motionPreference.addEventListener('change', () => {
      if (!motionPreference.matches) {
        heatmapClickObserver.disconnect();
        heatmapBenefitIcon.classList.remove('is-motion-ready', 'is-clicked');
      }
    });
  }

  const heatmapTooltip = heatmapCard.querySelector('.heatmap-reference-tooltip');
  const heatmapSpots = heatmapCard.querySelectorAll('.heatmap-hotspot, .heatmap-reference-hotspot');
  let activeHeatmapSpot = null;
  let heatmapPointerType = 'mouse';

  const hideHeatmapTooltip = () => {
    activeHeatmapSpot?.removeAttribute('aria-describedby');
    activeHeatmapSpot = null;
    if (heatmapTooltip) heatmapTooltip.hidden = true;
  };

  const showHeatmapTooltip = (button) => {
    const preview = button.closest('.heatmaps-preview-slot, .heatmaps-reference-preview');
    if (!preview || !preview.getBoundingClientRect().width || !heatmapTooltip) return;
    const stats = button.dataset.heatmapName
      ? { name: button.dataset.heatmapName, count: button.dataset.count, share: button.dataset.share }
      : (() => {
        const match = button.getAttribute('aria-label').match(/^(.*): (\d+) (?:checks|bytes), (.+)$/);
        return match
          ? { name: match[1], count: match[2], share: match[3] }
          : { name: button.getAttribute('aria-label'), count: 'OK', share: 'Verified' };
      })();

    activeHeatmapSpot?.removeAttribute('aria-describedby');
    activeHeatmapSpot = button;
    button.setAttribute('aria-describedby', heatmapTooltip.id);
    heatmapTooltip.querySelector('[data-heatmap-label] p').textContent = stats.name;
    heatmapTooltip.querySelector('[data-heatmap-count] p').textContent = stats.count;
    heatmapTooltip.querySelector('[data-heatmap-share] p').textContent = stats.share.startsWith('(') ? stats.share : `(${stats.share})`;
    preview.append(heatmapTooltip);
    heatmapTooltip.hidden = false;

    const frame = preview.getBoundingClientRect();
    const card = heatmapCard.getBoundingClientRect();
    const spot = button.getBoundingClientRect();
    const scaleX = frame.width / preview.offsetWidth;
    const scaleY = frame.height / preview.offsetHeight;
    const unit = parseFloat(getComputedStyle(document.documentElement).fontSize) / 16;
    const width = heatmapTooltip.offsetWidth;
    const height = heatmapTooltip.offsetHeight;
    const center = (spot.left + spot.width / 2 - frame.left) / scaleX;
    const minLeft = (card.left - frame.left) / scaleX + 12 * unit;
    const maxLeft = (card.right - frame.left) / scaleX - width - 12 * unit;
    const left = Math.max(minLeft, Math.min(center - width / 2, maxLeft));
    const cardTop = (card.top - frame.top) / scaleY;
    const above = (spot.top - frame.top) / scaleY - height - 14 * unit;
    const below = above < cardTop + 8 * unit;
    const top = below ? (spot.bottom - frame.top) / scaleY + 14 * unit : above;
    heatmapTooltip.style.left = `${left}px`;
    heatmapTooltip.style.top = `${top}px`;
    heatmapTooltip.style.setProperty('--tooltip-arrow-x', `${Math.max(18 * unit, Math.min(center - left, width - 18 * unit))}px`);
    heatmapTooltip.classList.toggle('is-below', below);
  };

  heatmapSpots.forEach((button) => {
    button.addEventListener('pointerenter', (event) => {
      if (event.pointerType === 'mouse') showHeatmapTooltip(button);
    });
    button.addEventListener('pointerleave', (event) => {
      if (event.pointerType === 'mouse' && activeHeatmapSpot === button) hideHeatmapTooltip();
    });
    button.addEventListener('focus', () => {
      if (heatmapPointerType !== 'touch' && button.matches(':focus-visible')) showHeatmapTooltip(button);
    });
    button.addEventListener('blur', () => {
      if (activeHeatmapSpot === button) hideHeatmapTooltip();
    });
    button.addEventListener('click', (event) => {
      if (heatmapPointerType === 'touch' || heatmapPointerType === 'pen') {
        if (activeHeatmapSpot === button) hideHeatmapTooltip();
        else showHeatmapTooltip(button);
      } else if (event.detail === 0) {
        showHeatmapTooltip(button);
      }
    });
  });

  document.addEventListener('pointerdown', (event) => {
    heatmapPointerType = event.pointerType;
    if (!event.target.closest('.heatmap-hotspot, .heatmap-reference-hotspot')) hideHeatmapTooltip();
  });
  document.addEventListener('keydown', (event) => {
    heatmapPointerType = 'keyboard';
    if (event.key === 'Escape') hideHeatmapTooltip();
  });
  window.addEventListener('resize', hideHeatmapTooltip);
}
