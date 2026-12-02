import { useEffect, useRef } from "react";
import { Link } from "react-router-dom";
import "../landing.css";

const links = [
  ["/dashboard", "Overview", true],
  ["/alerts", "Alerts"],
  ["/iocs", "IoC Explorer"],
  ["/honeypot", "Honeypot Matches"],
  ["/blocks", "Blocks"],
  ["/allowlist", "Allowlist"],
  ["/sources", "Sources"],
  ["/settings", "Settings"],
];

export default function Landing() {
  const pageRef = useRef(null);
  const videoRef = useRef(null);

  useEffect(() => {
    const page = pageRef.current;
    const video = videoRef.current;
    if (!page || !video) return undefined;

    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    let revealed = false;
    let disposed = false;

    const revealVideo = () => {
      if (revealed || reduceMotion.matches) return;
      revealed = true;
      page.classList.add("is-video-ready");
    };

    const playVideo = () => {
      if (reduceMotion.matches) {
        video.pause();
        return;
      }
      const attempt = video.play();
      if (attempt && typeof attempt.catch === "function") attempt.catch(() => {});
    };

    const primeVideo = () => {
      if (disposed) return;
      playVideo();
      requestAnimationFrame(() => requestAnimationFrame(revealVideo));
    };

    if (video.readyState >= 2) primeVideo();
    else video.addEventListener("loadeddata", primeVideo, { once: true });

    const onMotionPreferenceChange = (event) => {
      if (event.matches) {
        video.pause();
        page.classList.remove("is-video-ready");
      } else {
        playVideo();
        revealVideo();
      }
    };

    if (typeof reduceMotion.addEventListener === "function") {
      reduceMotion.addEventListener("change", onMotionPreferenceChange);
    } else if (typeof reduceMotion.addListener === "function") {
      reduceMotion.addListener(onMotionPreferenceChange);
    }

    return () => {
      disposed = true;
      video.removeEventListener("loadeddata", primeVideo);
      if (typeof reduceMotion.removeEventListener === "function") {
        reduceMotion.removeEventListener("change", onMotionPreferenceChange);
      } else if (typeof reduceMotion.removeListener === "function") {
        reduceMotion.removeListener(onMotionPreferenceChange);
      }
    };
  }, []);

  return (
    <div className="landing">
      <div className="page" ref={pageRef}>
        <div className="scene" aria-hidden="true">
          <div className="scene__plate">
            <img
              className="scene__layer scene__still"
              src="https://d2ol7oe51mr4n9.cloudfront.net/user_38xzZboKViGWJOttwIXH07lWA1P/f1631235-0a76-464d-8f1d-2c4b48a997d5.jpg"
              alt=""
              width="1672"
              height="941"
              decoding="async"
              fetchpriority="high"
            />
            <video
              ref={videoRef}
              className="scene__layer scene__video"
              src="https://d2ol7oe51mr4n9.cloudfront.net/user_38xzZboKViGWJOttwIXH07lWA1P/e71aea27-a808-4ae3-8231-a469d49285d4.mp4"
              poster="https://d2ol7oe51mr4n9.cloudfront.net/user_38xzZboKViGWJOttwIXH07lWA1P/f1631235-0a76-464d-8f1d-2c4b48a997d5.jpg"
              width="1280"
              height="720"
              autoPlay
              muted
              loop
              playsInline
              preload="auto"
              aria-hidden="true"
              tabIndex={-1}
            />
          </div>
          <div className="scene__vignette" />
        </div>

        <header className="nav enter" style={{ "--delay": "0.05s" }}>
          <Link className="brand" to="/" aria-label="DWIO home">
            <span className="brand__mark" aria-hidden="true" />
            <span>DWIO</span>
          </Link>

          <nav className="nav__links" aria-label="Primary">
            {links.map(([to, label, active]) => (
              <Link key={to} className={"nav__link" + (active ? " is-active" : "")} to={to}>
                {label}
              </Link>
            ))}
          </nav>

          <div className="nav__actions">
            <button className="lang" type="button" aria-label="Select language: English">
              <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                <circle cx="12" cy="12" r="8.6" stroke="currentColor" strokeWidth="1.2" />
                <path
                  d="M3.7 12h16.6M12 3.4c2.1 2.35 3.2 5.22 3.2 8.6s-1.1 6.25-3.2 8.6c-2.1-2.35-3.2-5.22-3.2-8.6S9.9 5.75 12 3.4Z"
                  stroke="currentColor"
                  strokeWidth="1.1"
                />
              </svg>
              <span>EN</span>
              <svg className="chevron" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                <path d="m3 4.5 3 3 3-3" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </button>
            <Link className="btn btn--solid" to="/dashboard">Get Started</Link>
            <Link className="btn btn--ghost" to="/dashboard">Log In</Link>
          </div>
        </header>

        <main className="hero">
          <div className="hero__inner">
            <div className="eyebrow enter" style={{ "--delay": "0.18s" }}>
              <svg viewBox="0 0 14 16" fill="none" aria-hidden="true">
                <path d="M8.35 1 2.2 9.02h4.32L5.63 15 11.8 6.97H7.48L8.35 1Z" fill="url(#boltGradient)" />
                <defs>
                  <linearGradient id="boltGradient" x1="2.2" y1="1" x2="11.8" y2="15" gradientUnits="userSpaceOnUse">
                    <stop stopColor="#ff9aca" />
                    <stop offset="1" stopColor="#b7a2ff" />
                  </linearGradient>
                </defs>
              </svg>
              <span>Intelligent Threat Intelligence Platform</span>
            </div>

            <h1 className="headline" aria-label="Intelligent Threat Intelligence For Complete Security Visibility">
              <span className="line" style={{ "--delay": "0.29s" }}>Intelligent Threat Intelligence</span>
              <span className="line" style={{ "--delay": "0.38s" }}>For Complete Security Visibility</span>
            </h1>

            <p className="copy enter" style={{ "--delay": "0.54s" }}>
              Collect Threat Intelligence, Discover Malicious Indicators, Correlate Honeypot Activity,
              And Make Informed Security Decisions From One Unified Platform.
            </p>

            <Link className="btn btn--solid btn--cta enter" to="/dashboard" style={{ "--delay": "0.68s" }}>
              Explore Dashboard
              <span className="arrow" aria-hidden="true">→</span>
            </Link>
          </div>
        </main>

        <div className="chips" aria-hidden="true">
          <div className="chip chip--ip">
            <span className="chip__icon">
              <svg viewBox="0 0 16 16" fill="none">
                <circle cx="8" cy="8" r="4.5" stroke="currentColor" strokeWidth="1" />
                <circle cx="8" cy="8" r="1.35" fill="currentColor" />
                <path d="M8 0.8v2.1M8 13.1v2.1M0.8 8h2.1M13.1 8h2.1" stroke="currentColor" strokeWidth="1" strokeLinecap="round" />
              </svg>
            </span>
            <span className="chip__meta">
              <span className="chip__label">IP</span>
              <span className="chip__value">185.220.101.45</span>
            </span>
          </div>

          <div className="chip chip--ioc">
            <span className="chip__icon">
              <svg viewBox="0 0 16 16" fill="none">
                <circle cx="8" cy="8" r="5.2" stroke="currentColor" strokeWidth="1" />
                <circle cx="8" cy="8" r="2.3" stroke="currentColor" strokeWidth="1" />
                <circle cx="8" cy="8" r="0.9" fill="currentColor" />
              </svg>
            </span>
            <span className="chip__meta">
              <span className="chip__label">IoC</span>
              <span className="chip__value">C2 beacon</span>
            </span>
          </div>

          <div className="chip chip--warn">
            <span className="chip__icon">
              <svg viewBox="0 0 16 16" fill="none">
                <path d="M8 1.9 14.2 13H1.8L8 1.9Z" stroke="currentColor" strokeWidth="1.1" strokeLinejoin="round" />
                <path d="M8 5.7v3.5" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
                <circle cx="8" cy="11.3" r="0.75" fill="currentColor" />
              </svg>
            </span>
            <span className="chip__meta">
              <span className="chip__label">Signal</span>
              <span className="chip__value">Malicious activity</span>
            </span>
          </div>

          <div className="chip chip--shield">
            <span className="chip__icon">
              <svg viewBox="0 0 16 16" fill="none">
                <path d="M8 1.5 13.2 3.4v4.15c0 3.1-2.1 5.65-5.2 6.95-3.1-1.3-5.2-3.85-5.2-6.95V3.4L8 1.5Z" stroke="currentColor" strokeWidth="1.05" strokeLinejoin="round" />
                <path d="m5.6 7.8 1.55 1.55 3.2-3.25" stroke="currentColor" strokeWidth="1.15" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </span>
            <span className="chip__meta">
              <span className="chip__label">Protected</span>
              <span className="chip__value">Asset secured</span>
            </span>
          </div>
        </div>

        <div className="scroll-hint enter" style={{ "--delay": "1.08s" }} aria-hidden="true">
          <svg viewBox="0 0 340 58" fill="none">
            <defs>
              <path id="scrollArc" d="M12 48 Q170 -3 328 48" />
            </defs>
            <path className="scroll-arc" d="M12 48 Q170 -3 328 48" />
            <text>
              <textPath href="#scrollArc" startOffset="8%">THREAT INTEL</textPath>
            </text>
            <text>
              <textPath href="#scrollArc" startOffset="92%" textAnchor="end">SECURITY</textPath>
            </text>
          </svg>
          <span className="mouse"><span /></span>
        </div>
      </div>
    </div>
  );
}
