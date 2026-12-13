import { useEffect } from 'react';

const CSS = `
.hallan-home{min-height:100vh;background:#f7f8fa;color:#1a2233;font-family:'Inter',sans-serif;}
.hallan-home h1,.hallan-home h2,.hallan-home h3{font-family:'Space Grotesk',sans-serif;}
.hallan-home a{color:inherit;}
.hallan-home header.topbar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;padding:16px 28px;background:#0e1e33;position:sticky;top:0;z-index:20;border-bottom:1px solid rgba(255,255,255,.08);}
.hallan-home .brand{display:flex;align-items:center;gap:14px;}
.hallan-home .brand .tag{width:42px;height:42px;display:flex;align-items:center;justify-content:center;}
.hallan-home .brand .tag img{width:100%;height:100%;object-fit:contain;}
.hallan-home .brand h1{font-size:19px;margin:0;letter-spacing:.2px;color:#f2f1ec;}
.hallan-home .brand .sub{font-size:11px;color:#93a8c4;text-transform:uppercase;letter-spacing:1.6px;margin-top:2px;}
.hallan-home .staffbtn{background:transparent;border:1px solid rgba(255,255,255,.25);color:#dbe4f2;padding:9px 18px;border-radius:7px;font-size:13px;text-decoration:none;transition:.15s;white-space:nowrap;}
.hallan-home .staffbtn:hover{border-color:#b8860b;color:#f2c85b;}
.hallan-home .hero{background:radial-gradient(circle at 85% 20%, rgba(184,134,11,.30), transparent 55%),linear-gradient(120deg,#0e1e33 0%,#173763 55%,#1d4b8f 100%);padding:100px 28px;text-align:center;}
.hallan-home .wordmark{color:#fff;font-size:clamp(56px,11vw,108px);margin:0;line-height:1;font-weight:700;letter-spacing:.5px;}
.hallan-home .wordmark-sub{color:#f2c85b;font-size:clamp(15px,2.4vw,22px);letter-spacing:8px;text-transform:uppercase;font-family:'JetBrains Mono',monospace;margin-top:14px;}
.hallan-home .services{max-width:1080px;margin:0 auto;padding:64px 28px 80px;}
.hallan-home .services-head{text-align:center;margin-bottom:44px;}
.hallan-home .eyebrow{color:#b8860b;font-size:12px;letter-spacing:2.5px;text-transform:uppercase;font-family:'JetBrains Mono',monospace;margin-bottom:10px;}
.hallan-home .services-head h3{font-size:28px;margin:0 0 8px;}
.hallan-home .services-head p{color:#667085;margin:0;font-size:15px;}
.hallan-home .cardgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:22px;}
.hallan-home .card{background:#fff;border:1px solid #e2e6ec;border-radius:12px;padding:28px 26px;text-decoration:none;color:#1a2233;display:flex;flex-direction:column;gap:10px;position:relative;transition:.18s;}
.hallan-home a.card:hover{transform:translateY(-3px);box-shadow:0 14px 30px -16px rgba(14,30,51,.28);border-color:#c9d2df;}
.hallan-home .card .icon{font-size:26px;line-height:1;}
.hallan-home .card h4{margin:2px 0 0;font-size:18px;}
.hallan-home .card p{margin:0;color:#667085;font-size:13.5px;line-height:1.55;flex:1;}
.hallan-home .status{font-family:'JetBrains Mono',monospace;font-size:10.5px;letter-spacing:1px;text-transform:uppercase;padding:4px 10px;border-radius:20px;width:fit-content;}
.hallan-home .status.live{background:rgba(184,134,11,.14);color:#8a6c1f;}
.hallan-home .status.soon{background:#eef0f3;color:#667085;}
.hallan-home .goto{font-size:13px;color:#b8860b;font-weight:600;margin-top:4px;}
.hallan-home .card.disabled{cursor:default;opacity:.85;}
.hallan-home footer{border-top:1px solid #e2e6ec;padding:28px;text-align:center;color:#667085;font-size:12.5px;}
.hallan-home .fmark{font-family:'JetBrains Mono',monospace;letter-spacing:.5px;}
@media(max-width:600px){
  .hallan-home .hero{padding:56px 20px 48px;}
  .hallan-home .services{padding:48px 20px 60px;}
}
@media (max-width: 920px) and (pointer: coarse),
       (max-width: 920px) and (hover: none) {
  .hallan-home{overscroll-behavior:none;}
  .hallan-home header.topbar{position:static;padding:10px 12px;flex-wrap:nowrap;}
  .hallan-home .brand .sub{display:none;}
  .hallan-home .brand h1{font-size:16px;}
  .hallan-home .brand .tag{width:32px;height:32px;}
  .hallan-home .hero{padding:28px 16px 22px;}
  .hallan-home .wordmark{font-size:42px;}
  .hallan-home .wordmark-sub{letter-spacing:3px;margin-top:6px;font-size:13px;}
  .hallan-home .services{padding:18px 12px 28px;}
  .hallan-home .services-head{margin-bottom:12px;}
  .hallan-home .services-head h3{font-size:20px;}
  .hallan-home .cardgrid{grid-template-columns:repeat(3, minmax(0, 1fr));gap:6px;}
  .hallan-home .card{padding:8px 6px 7px;gap:2px;border-radius:8px;touch-action:manipulation;}
  .hallan-home a.card:hover{transform:none;box-shadow:none;}
  .hallan-home .card .icon{font-size:16px;}
  .hallan-home .card h4{font-size:12px;line-height:1.2;}
  .hallan-home .card p,.hallan-home .services-head p{display:none;}
  .hallan-home .goto{font-size:11px;margin-top:2px;}
}
`;

export default function HomePage() {
  useEffect(() => {
    document.title = 'Hallan Cash & Carry — Portal';
  }, []);
  const year = new Date().getFullYear();
  return (
    <div className="hallan-home">
      <style>{CSS}</style>
      <header className="topbar">
        <div className="brand">
          <div className="tag"><img src="/assets/hallan-logo.png" alt="Hallan" /></div>
          <div>
            <h1>Hallan Cash &amp; Carry</h1>
            <div className="sub">Portal</div>
          </div>
        </div>
        <a className="staffbtn" href="/staff">Staff Sign In →</a>
      </header>
      <section className="hero">
        <h2 className="wordmark">Hallan</h2>
        <div className="wordmark-sub">Cash &amp; Carry</div>
      </section>
      <section className="services">
        <div className="services-head">
          <div className="eyebrow">Get Started</div>
          <h3>What are you here for?</h3>
          <p>Pick a service to continue.</p>
        </div>
        <div className="cardgrid">
          <a className="card" href="https://19999vahira.github.io/hallan-account-form/index.html" target="_blank" rel="noopener noreferrer">
            <div className="icon">📝</div>
            <div className="status live">Live</div>
            <h4>Open a Trade Account</h4>
            <p>Apply for a Hallan trade account online and start ordering within days.</p>
            <div className="goto">Start application →</div>
          </a>
          <div className="card disabled">
            <div className="icon">🍽️</div>
            <div className="status soon">Coming soon</div>
            <h4>Restaurant Orders</h4>
            <p>Order stock for your kitchen online, on your own schedule.</p>
          </div>
          <a className="card" href="/staff">
            <div className="icon">👥</div>
            <div className="status live">Live</div>
            <h4>Staff Portal</h4>
            <p>Holiday requests, rotas, and everything HR, in one login.</p>
            <div className="goto">Sign in →</div>
          </a>
          <a className="card" href="/picking">
            <div className="icon">📦</div>
            <div className="status live">Live</div>
            <h4>Picking Sheets</h4>
            <p>Build and print picking lists straight from live stock, by department.</p>
            <div className="goto">Open Picking Sheets →</div>
          </a>
          <a className="card" href="/management">
            <div className="icon">🗂️</div>
            <div className="status live">Live</div>
            <h4>Management</h4>
            <p>Walk the store, tick off each location, and see who checked it and when.</p>
            <div className="goto">Sign in →</div>
          </a>
          <a className="card" href="/rota">
            <div className="icon">🗓️</div>
            <div className="status live">Live</div>
            <h4>Rota</h4>
            <p>Build the weekly schedule, manage shifts, and see who's working when.</p>
            <div className="goto">Sign in →</div>
          </a>
        </div>
      </section>
      <footer>
        <div className="fmark">HALLAN CASH &amp; CARRY</div>
        <div style={{ marginTop: 6 }}>&copy; {year} Hallan Cash &amp; Carry. All rights reserved.</div>
      </footer>
    </div>
  );
}
