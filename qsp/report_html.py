"""Render the security report as one self-contained, offline HTML dashboard.

No external scripts, fonts or images. Every value that came from the SBOM or
the scanner is escaped; only http(s) links are emitted.
"""

from __future__ import annotations

import html
import math
from typing import Any

from .remediation import Upgrade, pick_fix, plan
from .report import Finding, Report

SEVERITIES = ("critical", "high", "medium", "low", "other")
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "other": "Other"}

CSS = """
:root{
  --black:#000;--white:#fff;
  --accent:#e0452b;--accent-text:#b3321c;--accent-tint:#fcebe7;
  --bg:#fff;--surface:#f6f6f5;--surface-2:#e8e8e6;--ink:#111;--ink-2:#55555a;--line:#dcdcd8;
  --crit:#9e2a2b;--high:#e0612b;--med:#b4881a;--low:#7d8ca3;--other:#9a9a9a;--ok:#2f7d55;
  --focus:#e0452b;
  --sans:"Segoe UI Variable Text","Segoe UI","SF Pro Text",-apple-system,Ubuntu,Cantarell,"Noto Sans",sans-serif;
  --mono:"Cascadia Mono","SF Mono","JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;
  color-scheme:light;
}
:root[data-theme="dark"]{
  --accent:#ff6a4d;--accent-text:#ff8a72;--accent-tint:#2a1510;
  --bg:#000;--surface:#111;--surface-2:#222;--ink:#f2f2f0;--ink-2:#a8a8ad;--line:#2c2c2c;
  --crit:#f06a6a;--high:#ff9147;--med:#e8c25a;--low:#9fb0c6;--other:#8a8a8a;--ok:#6cc999;
  --focus:#ff6a4d;color-scheme:dark;
}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){
  --accent:#ff6a4d;--accent-text:#ff8a72;--accent-tint:#2a1510;
  --bg:#000;--surface:#111;--surface-2:#222;--ink:#f2f2f0;--ink-2:#a8a8ad;--line:#2c2c2c;
  --crit:#f06a6a;--high:#ff9147;--med:#e8c25a;--low:#9fb0c6;--other:#8a8a8a;--ok:#6cc999;
  --focus:#ff6a4d;color-scheme:dark;}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 var(--sans);
  font-variant-numeric:tabular-nums}
a{color:inherit;text-decoration-color:var(--line);text-underline-offset:3px}
a:hover{color:var(--accent-text);text-decoration-color:currentColor}
:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
code,.id{font-family:var(--mono);font-size:.9em}
.wrap{max-width:1240px;margin:0 auto;padding:0 24px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}

/* masthead */
.mast{background:var(--black);color:var(--white);border-bottom:3px solid var(--accent)}
.mast .wrap{display:flex;gap:24px;align-items:center;justify-content:space-between;padding-top:18px;
  padding-bottom:18px;flex-wrap:wrap}
.brand{display:flex;gap:14px;align-items:center}
.mark{width:6px;height:34px;background:var(--accent)}
.brand h1{margin:0;font-size:17px;font-weight:600}
.brand p{margin:0;color:#bdbdbd;font-size:13px}
.mast dl{display:flex;gap:28px;margin:0;font-size:13px;flex-wrap:wrap}
.mast dt{color:#9e9e9e}.mast dd{margin:0;color:#fff}
.theme{background:transparent;color:#fff;border:1px solid #555;padding:6px 12px;font:inherit;
  font-size:13px;cursor:pointer}
.theme:hover{border-color:#fff}

/* section bar */
.sections{position:sticky;top:0;z-index:5;background:var(--bg);border-bottom:1px solid var(--line)}
.sections .wrap{display:flex;gap:4px;overflow-x:auto;scrollbar-width:none}
.sections a{flex:none;padding:12px 12px 10px;font-size:13.5px;color:var(--ink-2);text-decoration:none;
  border-bottom:2px solid transparent}
.sections a:hover{color:var(--ink)}
.sections a[aria-current="true"]{color:var(--ink);border-bottom-color:var(--accent)}
[id]{scroll-margin-top:64px}

/* trust chain */
.chain{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:0;border:1px solid var(--line);margin-top:32px}
.chain .link{position:relative;display:grid;grid-template-columns:auto 1fr;column-gap:12px;row-gap:2px;
  padding:18px 26px 18px 18px;color:inherit;text-decoration:none;border-right:1px solid var(--line)}
.chain .link:last-child{border-right:0}
.chain .link:not(:last-child)::after{content:"";position:absolute;right:-7px;top:50%;width:12px;height:12px;
  background:var(--bg);border-top:1px solid var(--line);border-right:1px solid var(--line);
  transform:translateY(-50%) rotate(45deg);z-index:1}
.chain .link:hover{background:var(--surface)}
.chain .no{grid-row:span 3;width:22px;height:22px;border-radius:50%;display:grid;place-items:center;
  font-size:12px;font-weight:700;border:1.5px solid var(--ok);color:var(--ok)}
.chain .warn .no{border-color:var(--accent);color:var(--accent-text)}
.chain .val{font-size:26px;font-weight:700;line-height:1.1}
.chain .val small{font-size:14px;color:var(--ink-2);font-weight:500}
.chain .lab{font-size:13.5px;font-weight:600}
.chain .det{font-size:12.5px;color:var(--ink-2)}
.chain code{font-size:11.5px}

/* inventory */
.inv-wrap{max-height:520px;overflow:auto}
.inv-wrap thead th{position:sticky;top:0;background:var(--bg);z-index:1}
.inv-name{font-weight:600;font-family:var(--mono);font-size:13px}
td small{display:block;color:var(--ink-2);font-size:12.5px}
.checks span{display:inline-block;font-size:12px;padding:1px 7px;margin:2px 4px 2px 0;border:1px solid var(--line)}
.checks .ok{color:var(--ok)}.checks .bad{color:var(--accent-text);border-color:currentColor}

/* verdict */
.verdict{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(0,1fr);gap:0;border-bottom:1px solid var(--line)}
.verdict-main{padding:36px 32px 32px 0}
.status{display:inline-flex;align-items:center;gap:8px;font-weight:600;font-size:13px;padding:4px 10px;
  border-radius:2px}
.status::before{content:"";width:8px;height:8px;border-radius:50%;background:currentColor}
.status.blocked{color:var(--accent-text);background:var(--accent-tint)}
.status.passed{color:var(--ok);background:var(--surface)}.status.none{color:var(--ink-2);background:var(--surface)}
.verdict h2{font-size:clamp(28px,4vw,44px);line-height:1.08;margin:14px 0 10px;font-weight:700;
  letter-spacing:-.015em;max-width:18ch}
.reasons{list-style:none;padding:0;margin:16px 0 0;display:grid;gap:8px}
.reasons li{display:flex;gap:10px;align-items:baseline}
.reasons li::before{content:"";flex:none;width:6px;height:6px;border-radius:50%;background:var(--accent);transform:translateY(-2px)}
.verdict-side{border-left:1px solid var(--line);padding:32px 0 32px 32px;display:flex;gap:24px;align-items:center}
.donut text{fill:var(--ink)}
.legend{list-style:none;margin:0;padding:0;display:grid;gap:10px;font-size:14px;min-width:190px}
.legend .flink{display:grid;grid-template-columns:10px 1fr auto;gap:10px;align-items:center;
  text-decoration:none;padding:3px 6px;margin:-3px -6px}
.legend .flink:hover{background:var(--surface)}
.legend b{font-weight:650}
.legend-total{border-top:1px solid var(--line);padding-top:10px;color:var(--ink-2)}.legend small{color:var(--ink-2);text-align:right}
.legend b{font-weight:650}
.sw{width:10px;height:10px;border-radius:50%}
.rings circle{fill:none;stroke-linecap:butt;transition:opacity .12s}
.ring-n{font-size:11px;font-weight:650;fill:var(--ink-2);pointer-events:none;font-variant-numeric:tabular-nums}
.ring-seg{cursor:pointer}.rings:hover .ring-seg circle{opacity:.55}
.rings .ring-seg:hover circle,.rings .ring-seg:focus-visible circle{opacity:1}
.ring-seg:focus-visible{outline:none}

/* fix first */
section{border-bottom:1px solid var(--line)}
section.wrap{padding-top:40px;padding-bottom:40px}
section.wrap.figs{padding-top:32px;padding-bottom:0;border-bottom:0}
section>header{display:flex;justify-content:space-between;align-items:end;gap:16px;margin-bottom:18px;
  flex-wrap:wrap}
section h3{margin:0;font-size:20px;font-weight:650;letter-spacing:-.005em}
section header p{margin:4px 0 0;color:var(--ink-2);max-width:70ch}
.plan{display:grid;gap:0;border-top:2px solid var(--ink)}
.step{display:grid;grid-template-columns:44px minmax(160px,1.1fr) minmax(220px,1.4fr) minmax(200px,1.6fr) 110px;
  gap:16px;align-items:center;padding:16px 0;border-bottom:1px solid var(--line)}
.step .n{font-size:22px;font-weight:700;color:var(--ink-2)}
.step .comp{font-weight:650;font-size:16px}
.step .ver{font-family:var(--mono);font-size:14px}
.step .ver b{color:var(--ink)}
.step .ver .arrow{color:var(--ink-2);padding:0 6px}
.step .gain{text-align:right;font-size:14px;color:var(--ink-2)}
.step .gain b{display:block;font-size:22px;color:var(--ink)}
.stack{display:flex;gap:2px;height:8px;background:var(--surface-2);width:100%;border-radius:4px;overflow:hidden}
.stack span{display:block;height:100%}
.kevtag{display:inline-block;color:var(--accent-text);background:var(--accent-tint);font-weight:600;font-size:11.5px;
  padding:1px 6px;margin-left:8px;vertical-align:2px;border-radius:2px}
.nofix{padding:14px 0 0;color:var(--ink-2);font-size:14px}

/* figures */
.figures{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border:1px solid var(--line)}
.fig{display:block;padding:18px 18px 16px;border-right:1px solid var(--line);text-decoration:none;color:inherit}
.fig:hover{background:var(--surface)}
.fig:last-child{border-right:0}
.fig .k{display:block;font-size:13px;color:var(--ink-2)}
.fig .v{display:block;margin:6px 0 0;font-size:30px;font-weight:700;line-height:1}
.fig .v small{font-size:15px;color:var(--ink-2);font-weight:500}
.fig .meter{display:block;height:4px;background:var(--surface-2);margin-top:12px}
.fig .meter i{display:block;height:100%;background:var(--ink)}
.fig.alert .meter i{background:var(--accent)}
.fig.good .meter i{background:var(--ok)}
.fig.alert .k::after{content:"";display:inline-block;width:6px;height:6px;border-radius:50%;
  background:var(--accent);margin-left:8px;vertical-align:2px}

/* component risk */
.bars{display:grid;gap:10px}
.bar{display:grid;grid-template-columns:150px 1fr 70px;gap:14px;align-items:center;font-size:14px}
.bar .label{font-weight:600}
.flink{color:inherit;text-decoration:underline;text-decoration-color:var(--line);text-underline-offset:3px}
.flink:hover{text-decoration-color:var(--accent)}.bar .label small{display:block;font-weight:400;color:var(--ink-2);
  font-family:var(--mono);font-size:12px}
.bar .total{text-align:right;color:var(--ink-2)}

/* findings table */
.toolbar{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:12px}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{font:inherit;font-size:13px;padding:5px 11px;background:var(--bg);color:var(--ink);
  border:1px solid var(--line);cursor:pointer}
.chip[aria-pressed="true"]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
.search{margin-left:auto;display:flex;align-items:center;gap:8px}
.search input{font:inherit;font-size:14px;padding:6px 10px;border:1px solid var(--line);background:var(--bg);
  color:var(--ink);width:240px}
.count{font-size:13px;color:var(--ink-2);margin:0 0 8px}
.active{display:flex;gap:12px;align-items:center;font-size:14px;margin:0 0 10px;padding:8px 12px;
  background:var(--accent-tint);border-left:3px solid var(--accent)}
.active[hidden]{display:none}
.table-wrap{overflow-x:auto;border-top:2px solid var(--ink)}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:10px 10px;border-bottom:1px solid var(--line);vertical-align:middle}
th{font-weight:600;font-size:13px;color:var(--ink-2);white-space:nowrap}
th button{all:unset;cursor:pointer;display:inline-flex;gap:4px;align-items:center}
th button:focus-visible{outline:3px solid var(--focus)}
th[aria-sort] button::after{content:"↕";opacity:.45;font-size:11px}
th[aria-sort="ascending"] button::after{content:"↑";opacity:1}
th[aria-sort="descending"] button::after{content:"↓";opacity:1}
td.num,th.num{text-align:right}
tr.row:hover td{background:var(--surface)}
.sev{display:inline-flex;align-items:center;gap:8px;font-weight:500}
.sev::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--other)}
.sev.critical::before{background:var(--crit)}.sev.high::before{background:var(--high)}
.sev.medium::before{background:var(--med)}.sev.low::before{background:var(--low)}
.more{font:inherit;font-size:13px;background:none;border:1px solid var(--line);color:var(--ink);
  padding:3px 9px;cursor:pointer;white-space:nowrap}
tr.detail td{background:var(--surface);padding:18px 18px 20px}
.detail-grid{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1fr);gap:28px}
.detail-grid p{margin:0 0 10px;max-width:80ch}
.detail-grid dl{margin:0;display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:13.5px}
.detail-grid dt{color:var(--ink-2)}.detail-grid dd{margin:0}
.empty{padding:24px 0;color:var(--ink-2)}
.muted{color:var(--ink-2)}

/* lower panels */
.cols{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);gap:40px}
.cols section{border-bottom:0;padding-top:0}
.list{list-style:none;margin:0;padding:0;border-top:2px solid var(--ink)}
.list li{display:grid;grid-template-columns:1fr auto;gap:12px;padding:10px 0;border-bottom:1px solid var(--line);
  font-size:14px}
.list li small{display:block;color:var(--ink-2);font-size:12.5px}
.pill{font-size:12.5px;padding:2px 8px;border:1px solid var(--line);white-space:nowrap;align-self:center}
.pill.ok{color:var(--ok);border-color:currentColor}.pill.warn{color:var(--accent-text);border-color:currentColor}
.hardening{list-style:none;margin:0;padding:0;border-top:2px solid var(--ink)}
.hardening li{padding:14px 0;border-bottom:1px solid var(--line)}
.h-head{display:flex;gap:14px;align-items:baseline;flex-wrap:wrap}
.h-head b{font-weight:600}.h-id{margin-left:auto;color:var(--ink-2);font-size:12px}
.hardening p{margin:6px 0 0;max-width:90ch;font-size:14px}
.h-loc{color:var(--ink-2)}.h-fix{color:var(--ink-2)}
.boot{margin-top:24px;border-top:2px solid var(--ink);padding-top:12px}
.boot h4{margin:0;font-size:15px}.boot p{margin:4px 0 10px;font-size:13.5px}
.svc{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:6px}
.svc li{border:1px solid var(--line);padding:3px 9px;font-size:13px;display:flex;gap:6px;align-items:baseline}
.svc li.net{border-color:var(--accent)}.svc li small{color:var(--ink-2);font-size:12px}
.triaged{margin-top:16px;font-size:14px}.triaged summary{cursor:pointer;color:var(--ink-2)}
.triaged ul{list-style:none;padding:0;margin:8px 0 0;border-top:1px solid var(--line)}
.triaged li{padding:8px 0;border-bottom:1px solid var(--line);display:flex;gap:8px;flex-wrap:wrap;align-items:baseline}
.triaged li small{flex-basis:100%;color:var(--ink-2)}
.bin-wrap{margin-top:24px;border-top:2px solid var(--ink)}
.bin-wrap caption{text-align:left;color:var(--ink-2);font-size:13px;padding:10px 0}
.bin-wrap th small,.bin-wrap td small{display:inline;color:var(--ink-2);font-size:12px;margin-left:2px}
.bin-wrap th[scope=row] small{display:block;margin:0}
.bin-wrap td.gap{color:var(--accent-text);font-weight:600}
.secret{border-left:3px solid var(--accent);background:var(--surface);padding:14px 16px;margin-bottom:10px}
.secret b{display:block}
.secret p{margin:6px 0 0;color:var(--ink-2);font-size:14px}
.integrity{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0;border:1px solid var(--line);
  margin-bottom:22px}
.integrity div{padding:14px 16px;border-right:1px solid var(--line)}
.integrity div:last-child{border-right:0}
.integrity b{display:block;font-size:24px}
.integrity span{color:var(--ink-2);font-size:13px}
footer.method{padding:32px 24px 56px;color:var(--ink-2);font-size:13.5px}
footer.method h3{color:var(--ink);font-size:15px;margin:0 0 8px}
footer.method ul{margin:0;padding-left:18px;max-width:90ch}
footer.method li{margin-bottom:6px}

@media (max-width:980px){
  .verdict{grid-template-columns:1fr}.verdict-main{padding-right:0}
  .verdict-side{border-left:0;border-top:1px solid var(--line);padding-left:0}
  .figures{grid-template-columns:repeat(2,minmax(0,1fr))}.fig{border-bottom:1px solid var(--line)}
  .step{grid-template-columns:32px 1fr;row-gap:8px}.step>*:nth-child(n+3){grid-column:2}
  .step .gain{text-align:left}
  .cols,.detail-grid{grid-template-columns:1fr}
  .chain{grid-template-columns:1fr 1fr}.chain .link:nth-child(2){border-right:0}
  .chain .link:nth-child(-n+2){border-bottom:1px solid var(--line)}.chain .link::after{display:none}
  .search{margin-left:0}.search input{width:100%}
}
@media (max-width:560px){
  .wrap{padding:0 16px}.figures{grid-template-columns:repeat(2,minmax(0,1fr))}
  .fig{border-right:0;border-bottom:1px solid var(--line)}.bar{grid-template-columns:100px 1fr 48px}
  .verdict-side{flex-direction:column;align-items:flex-start}
}
@media (prefers-reduced-motion:reduce){.rings circle{transition:none}}
@media print{
  .theme,.toolbar,.more,.sections{display:none}.inv-wrap{max-height:none}.mast{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  tr.detail{display:table-row!important}section{break-inside:avoid-page}
}
"""

JS = """
(function(){
  /* section bar: mark the section in view */
  var links=[].slice.call(document.querySelectorAll('.sections a'));
  var targets=links.map(function(l){return document.getElementById(l.getAttribute('href').slice(1));});
  function mark(){
    var y=window.scrollY+90, cur=0;
    targets.forEach(function(t,i){ if(t && t.getBoundingClientRect().top+window.scrollY<=y) cur=i; });
    links.forEach(function(l,i){ l.setAttribute('aria-current', String(i===cur)); });
  }
  window.addEventListener('scroll',mark,{passive:true}); mark();

  /* inventory filters */
  var ib=document.getElementById('inv-rows'); if(!ib) return;
  var irows=[].slice.call(ib.querySelectorAll('tr')), ichips=[].slice.call(document.querySelectorAll('.inv-chips .chip'));
  var iq=document.getElementById('inv-q'), ishown=document.getElementById('inv-shown'), origin='all';
  function iapply(){
    var term=(iq.value||'').trim().toLowerCase(), n=0;
    irows.forEach(function(r){
      var ok=(origin==='all'||r.dataset.origin===origin)&&(!term||r.dataset.text.indexOf(term)>=0);
      r.hidden=!ok; if(ok) n++;
    });
    ishown.textContent=n;
  }
  ichips.forEach(function(c){c.addEventListener('click',function(){
    origin=c.dataset.origin; ichips.forEach(function(o){o.setAttribute('aria-pressed',String(o===c));}); iapply();});});
  iq.addEventListener('input',iapply);
})();
(function(){
  var root=document.documentElement, btn=document.getElementById('theme');
  function current(){return root.getAttribute('data-theme')||
    (window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');}
  function label(){var d=current()==='dark';btn.textContent=d?'Light theme':'Dark theme';
    btn.setAttribute('aria-pressed',String(d));}
  try{var saved=localStorage.getItem('qsp-theme');if(saved)root.setAttribute('data-theme',saved);}catch(e){}
  label();
  btn.addEventListener('click',function(){var next=current()==='dark'?'light':'dark';
    root.setAttribute('data-theme',next);try{localStorage.setItem('qsp-theme',next);}catch(e){}label();});

  var tbody=document.getElementById('rows'); if(!tbody) return;
  var rows=[].slice.call(tbody.querySelectorAll('tr.row'));
  var chips=[].slice.call(document.querySelectorAll('.find-chips .chip'));
  var q=document.getElementById('q'), shown=document.getElementById('shown');
  var filter='all', active=document.getElementById('active'), activeLabel=document.getElementById('active-label');
  var names={all:'All findings',kev:'Known exploited',fix:'Fix available',crithigh:'Critical or high',
    critical:'Critical',high:'High',medium:'Medium',low:'Low'};
  function match(r){
    if(filter==='all') return true;
    if(filter==='kev') return r.dataset.kev==='1';
    if(filter==='fix') return r.dataset.fix==='1';
    if(filter==='crithigh') return r.dataset.sev==='critical'||r.dataset.sev==='high';
    if(filter.indexOf('comp:')===0) return r.dataset.comp===filter.slice(5);
    return r.dataset.sev===filter;
  }
  function setFilter(f){
    filter=f;
    chips.forEach(function(o){o.setAttribute('aria-pressed',String(o.dataset.filter===f));});
    var label=f.indexOf('comp:')===0?'component '+f.slice(5):names[f];
    active.hidden=f==='all'; activeLabel.textContent=label||f; apply();
  }
  function apply(){
    var term=(q.value||'').trim().toLowerCase(), n=0;
    rows.forEach(function(r){
      var ok=match(r);
      if(ok&&term) ok=r.dataset.text.indexOf(term)>=0;
      r.hidden=!ok; var d=document.getElementById(r.dataset.detail);
      if(!ok){d.hidden=true;r.querySelector('.more').setAttribute('aria-expanded','false');}
      if(ok) n++;
    });
    shown.textContent=n;
  }
  chips.forEach(function(c){c.addEventListener('click',function(){setFilter(c.dataset.filter);});});
  document.getElementById('clear').addEventListener('click',function(){q.value='';setFilter('all');});
  document.addEventListener('click',function(e){
    var a=e.target.closest('.flink'); if(!a||!a.dataset.filter) return;
    q.value=''; setFilter(a.dataset.filter);
  });
  q.addEventListener('input',apply);
  tbody.addEventListener('click',function(e){
    var b=e.target.closest('.more'); if(!b) return;
    var d=document.getElementById(b.getAttribute('aria-controls')), open=b.getAttribute('aria-expanded')==='true';
    b.setAttribute('aria-expanded',String(!open)); b.textContent=open?'Details':'Hide'; d.hidden=open;
  });
  [].slice.call(document.querySelectorAll('th[data-key] button')).forEach(function(b){
    b.addEventListener('click',function(){
      var th=b.parentNode, key=th.dataset.key, dir=th.getAttribute('aria-sort')==='descending'?'ascending':'descending';
      [].slice.call(document.querySelectorAll('th[data-key]')).forEach(function(o){
        if(o!==th) o.setAttribute('aria-sort','none');});
      th.setAttribute('aria-sort',dir);
      var num=th.dataset.type==='num';
      rows.sort(function(a,b){var x=a.dataset[key],y=b.dataset[key];
        var c=num?(parseFloat(x)-parseFloat(y)):x.localeCompare(y,undefined,{numeric:true});
        return dir==='ascending'?c:-c;});
      rows.forEach(function(r){tbody.appendChild(r);tbody.appendChild(document.getElementById(r.dataset.detail));});
    });
  });
})();
"""


def _e(v: Any) -> str:
    return html.escape(str(v), quote=True)


def _sev(f: Finding) -> str:
    s = f.severity.lower()
    return s if s in SEV_LABEL else "other"


def _donut(counts: dict[str, int]) -> str:
    """Radial bar chart: one ring per severity (critical outermost), each arc starting
    at twelve o'clock and running anticlockwise. The largest count spans three quarters
    of a turn and the others are scaled to it; each count is labelled at its arc's start,
    in the open top-right quadrant. Arcs have solid bodies with brush-roughened edges."""
    total = sum(counts[s] for s in SEVERITIES)
    levels = [s for s in SEVERITIES if s != "other" or counts[s]]
    biggest = max((counts[s] for s in levels), default=0)
    cx = cy = 110
    width, gap, outer = 13, 6, 100
    arcs, labels = [], []
    for i, s in enumerate(levels):
        r = outer - i * (width + gap)
        circ = 2 * math.pi * r
        n = counts[s]
        label = f"{n} {SEV_LABEL[s].lower()}"
        labels.append(
            f'<text class="ring-n" x="{cx + 7}" y="{cy - r + 4:.1f}">{n}</text>')
        if not n:
            continue
        sweep = 270 * n / biggest
        length = circ * sweep / 360
        # Drawn clockwise from (top - sweep) so it ends at the top: reads as anticlockwise.
        arcs.append(
            f'<a class="flink ring-seg" href="#find-h" data-filter="{s}" aria-label="Show {_e(label)}">'
            f"<title>{_e(label)}</title>"
            f'<circle cx="{cx}" cy="{cy}" r="{r}" stroke="var({_var(s)})" stroke-width="{width}" '
            f'stroke-dasharray="{length:.2f} {circ:.2f}" transform="rotate({-90 - sweep:.2f} {cx} {cy})"/></a>'
        )
    summary = ", ".join(f"{counts[s]} {SEV_LABEL[s].lower()}" for s in levels)
    return (
        f'<svg class="rings" viewBox="0 0 220 220" width="232" height="232" role="group" '
        f'aria-label="{_e(total)} findings: {_e(summary or "none")}">'
        '<defs><filter id="pencil" x="-10%" y="-10%" width="120%" height="120%">'
        '<feTurbulence type="fractalNoise" baseFrequency="0.55" numOctaves="3" seed="4" result="grain"/>'
        '<feDisplacementMap in="SourceGraphic" in2="grain" scale="3.2" xChannelSelector="R" yChannelSelector="G"/>'
        "</filter></defs>"
        f'<g filter="url(#pencil)">{"".join(arcs)}</g>{"".join(labels)}'
        f'<text x="{cx}" y="{cy + 6}" text-anchor="middle" font-size="26" font-weight="700" '
        f'style="fill:var(--ink);pointer-events:none">{total}</text>'
        f'<text x="{cx}" y="{cy + 20}" text-anchor="middle" font-size="9.5" '
        f'style="fill:var(--ink-2);pointer-events:none">findings</text></svg>'
    )


_SOURCE = {
    "package-description": "version from QNX package description",
    "binary-string": "version read from the binary",
    "package-version": "version from QNX package number",
}


def _flink(text: str, filt: str, cls: str = "") -> str:
    """A link that jumps to the findings table and applies a filter."""
    return f'<a class="flink {cls}" href="#find-h" data-filter="{_e(filt)}">{text}</a>'


def _var(sev: str) -> str:
    return {"critical": "--crit", "high": "--high", "medium": "--med", "low": "--low"}.get(sev, "--other")


def _stack(findings: list[Finding], scale: int) -> str:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[_sev(f)] += 1
    parts = "".join(
        f'<span style="width:{100 * counts[s] / scale:.2f}%;background:var({_var(s)})"></span>'
        for s in SEVERITIES if counts[s]
    )
    label = ", ".join(f"{counts[s]} {SEV_LABEL[s].lower()}" for s in SEVERITIES if counts[s])
    return f'<div class="stack" role="img" aria-label="{_e(label)}" title="{_e(label)}">{parts}</div>'


def _verdict(r: Report) -> str:
    if r.gate is None:
        cls, badge, head = "none", "Gate not configured", "Review the findings below before release"
        reasons = ""
    elif r.gate:
        cls, badge, head = "blocked", "Release blocked", "This image does not meet the release policy"
        reasons = "<ul class=reasons>" + "".join(f"<li>{_e(x)}</li>" for x in r.gate) + "</ul>"
    else:
        cls, badge, head = "passed", "Release gate passed", "This image meets the release policy"
        reasons = ""
    counts = r.counts()
    legend = "".join(
        "<li>" + _flink(
            f'<span class="sw" style="background:var({_var(s)})"></span>{SEV_LABEL[s]}<b>{counts[s]}</b>', s)
        + "</li>"
        for s in SEVERITIES if s != "other" or counts[s]
    )
    return f"""<div class="verdict wrap" id="overview">
  <div class="verdict-main"><span class="status {cls}">{badge}</span><h2>{head}</h2>{reasons}</div>
  <div class="verdict-side">{_donut(counts)}<ul class="legend">{legend}</ul></div>
</div>"""


def _plan(upgrades: list[Upgrade], total: int) -> str:
    fixable = [u for u in upgrades if u.target]
    resolved = sum(len(u.resolves) for u in fixable)
    if not fixable:
        return ('<section class="wrap"><header><h3>Fix first</h3></header>'
                '<p class="empty">No listed fix versions for the matched findings.</p></section>')
    scale = max(len(u.resolves) for u in fixable)
    steps = []
    for i, u in enumerate(fixable, 1):
        kev = f'<span class="kevtag">KEV {u.kev}</span>' if u.kev else ""
        steps.append(
            f'<div class="step"><span class="n">{i}</span>'
            f'<div class="comp">{_flink(_e(u.component), "comp:" + u.component)}{kev}</div>'
            f'<div class="ver">{_e(u.installed)}<span class="arrow" aria-label="upgrade to">to</span>'
            f'<b>{_e(u.target)}</b></div>'
            f'<div>{_stack(u.resolves, scale)}</div>'
            f'<div class="gain"><b>{len(u.resolves)}</b>resolved</div></div>'
        )
    nofix = sum(len(u.unresolved) for u in upgrades)
    noun_nofix = "finding has" if nofix == 1 else "findings have"
    nofix_html = (f'<p class="nofix">{nofix} {noun_nofix} no fix version listed: track '
                  "with QNX and the upstream project.</p>" if nofix else "")
    noun = "upgrade" if len(fixable) == 1 else "upgrades"
    return f"""<section class="wrap" aria-labelledby="fix-h"><header><div>
  <h3 id="fix-h">Fix first: {len(fixable)} {noun} resolve {resolved} of {total} findings</h3>
  <p>The smallest version that fixes each finding, preferring the release branch already in the image.
  Rebuild the image with these versions, then rerun the audit.</p></div></header>
  <div class="plan">{"".join(steps)}</div>{nofix_html}</section>"""


def _findings(r: Report, upgrades: list[Upgrade]) -> str:
    if not r.findings:
        return ('<section class="wrap" aria-labelledby="find-h"><header><h3 id="find-h">Findings</h3></header>'
                '<p class="empty">No open vulnerabilities in the scanned components.</p>'
                f'{_triaged(r)}</section>')
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "other": 0}
    rows = []
    for i, f in enumerate(r.findings):
        sev = _sev(f)
        did = f"d{i}"
        kev = '<span class="kevtag">KEV</span>' if f.kev else ""
        epss = f.epss or 0.0
        pctl = f.epss_percentile or 0.0
        epss_txt = f"{epss * 100:.1f}%" if f.epss is not None else "n/a"
        pick = pick_fix(f.installed, f.fixed_in)
        idlink = f'<a class="id" href="{_e(f.url)}">{_e(f.id)}</a>' if f.url else f'<span class="id">{_e(f.id)}</span>'
        fixes = ", ".join(x.lstrip("*") for x in f.fixed_in) or "none listed"
        text = " ".join([f.id, f.component, f.installed, f.description]).lower()
        rows.append(
            f'<tr class="row" data-detail="{did}" data-sev="{sev}" data-kev="{int(f.kev)}" '
            f'data-fix="{int(bool(f.fixed_in))}" data-text="{_e(text)}" data-id="{_e(f.id)}" '
            f'data-comp="{_e(f.component)}" data-sevrank="{rank[sev]}" data-epss="{epss:.6f}" '
            f'data-risk="{f.risk or 0.0:.6f}">'
            f"<td>{idlink}{kev}</td><td>{_e(f.component)}</td><td><code>{_e(f.installed)}</code></td>"
            f'<td><span class="sev {sev}">{SEV_LABEL[sev]}</span></td>'
            f'<td>{"<code>" + _e(pick) + "</code>" if pick else "<span class=muted>none listed</span>"}</td>'
            f'<td class="num" title="Percentile {pctl * 100:.0f}">{epss_txt}</td>'
            f'<td class="num"><button class="more" aria-expanded="false" aria-controls="{did}">Details</button></td></tr>'
        )
        kev_dd = f"<dt>Known exploited</dt><dd>On CISA KEV since {_e(f.kev_date)}</dd>" if f.kev else ""
        cvss_dd = f"<dt>CVSS base</dt><dd>{f.cvss:.1f}</dd>" if f.cvss is not None else ""
        pct = f" (percentile {f.epss_percentile * 100:.0f})" if f.epss_percentile is not None else ""
        source = f'<p><a href="{_e(f.url)}">Read the advisory</a></p>' if f.url else ""
        desc = _e(f.description) if f.description else "No description in the scanner data."
        rows.append(
            f'<tr class="detail" id="{did}" hidden><td colspan="7"><div class="detail-grid">'
            f"<div><p>{desc}</p>{source}</div>"
            f"<dl><dt>Fixed in</dt><dd><code>{_e(fixes)}</code></dd>{cvss_dd}"
            f"<dt>Exploit chance</dt><dd>{epss_txt}{pct}</dd>{kev_dd}</dl></div></td></tr>"
        )
    c = r.counts()
    fix_n = sum(1 for f in r.findings if f.fixed_in)
    chips = [("all", f"All {len(r.findings)}"), ("kev", f"Known exploited {c['kev']}"),
             ("crithigh", f"Critical or high {c['critical'] + c['high']}"), ("fix", f"Fix available {fix_n}")]
    chip_html = "".join(
        f'<button class="chip" data-filter="{k}" aria-pressed="{str(k == "all").lower()}">{_e(v)}</button>'
        for k, v in chips)

    def th(label: str, key: str, num: bool = False, right: bool | None = None) -> str:
        cls = ' class="num"' if (num if right is None else right) else ""
        typ = ' data-type="num"' if num else ""
        return f'<th scope="col"{cls} data-key="{key}"{typ} aria-sort="none"><button type="button">{label}</button></th>'

    return f"""<section class="wrap" aria-labelledby="find-h"><header><div><h3 id="find-h">Findings</h3>
  <p>Known-exploited first, then by risk. Select a severity in the chart or a component above to filter.</p></div></header>
  <div class="toolbar"><div class="chips find-chips" role="group" aria-label="Filter findings">{chip_html}</div>
  <label class="search"><span class="sr">Search findings</span>
  <input id="q" type="search" placeholder="Search ID, component or text" autocomplete="off"></label></div>
  <div class="active" id="active" hidden>Filtered by <b id="active-label"></b>
  <button type="button" class="chip" id="clear">Clear filter</button></div>
  <p class="count" aria-live="polite">Showing <span id="shown">{len(r.findings)}</span> of {len(r.findings)}</p>
  <div class="table-wrap"><table><thead><tr>
  {th("Vulnerability", "id")}{th("Component", "comp")}<th scope="col">Installed</th>
  {th("Severity", "sevrank", True, right=False)}<th scope="col">Fix</th>{th("Exploit chance", "epss", True)}
  <th scope="col"><span class="sr">Details</span></th></tr></thead>
  <tbody id="rows">{"".join(rows)}</tbody></table></div>{_triaged(r)}</section>"""


def _signatures(r: Report) -> str:
    sig = r.signatures
    if not sig.get("checked"):
        return '<p class="muted">Package signatures were not checked.</p>'
    counts = sig.get("counts", {})
    total = sum(int(v) for v in counts.values())
    valid = int(counts.get("valid", 0)) + int(counts.get("untrusted", 0))
    signers = sig.get("signers", {})
    keys = "".join(f"<code>{_e(k[:16])}…{_e(k[-8:])}</code>" for k in signers)
    if not sig.get("problems") and len(signers) == 1:
        line = f"All {total} package records carry a valid QNX signature, all from one key {keys}."
    else:
        line = (f"{valid} of {total} package records have a valid signature; "
                f"{len(sig.get('problems', []))} need attention. Signing keys: {keys or 'none'}.")
    problems = "".join(
        f"<li><code>{_e(p.get('package', ''))}</code>: {_e(p.get('status', ''))} {_e(p.get('detail', ''))}</li>"
        for p in sig.get("problems", [])[:20])
    return f'<p>{line}</p>' + (f'<ul class="problems">{problems}</ul>' if problems else "")


_VEX_LABEL = {"not_affected": "Not affected", "false_positive": "False positive",
              "resolved": "Resolved", "resolved_with_pedigree": "Resolved"}


def _triaged(r: Report) -> str:
    if not r.triaged:
        return ""
    items = "".join(
        f'<li><code>{_e(f.id)}</code> in <b>{_e(f.component)}</b> <code>{_e(f.installed)}</code>'
        f'<span class="pill">{_e(_VEX_LABEL.get(f.vex_state, f.vex_state))}</span>'
        f'<small>{_e(f.vex_justification.replace("_", " "))}'
        f'{" · " if f.vex_justification and f.vex_detail else ""}{_e(f.vex_detail)}</small></li>'
        for f in r.triaged)
    return (f'<details class="triaged"><summary>Triaged out by VEX: {len(r.triaged)} '
            f'(not counted, not gated)</summary><ul>{items}</ul></details>')


def _services(r: Report) -> str:
    if not r.boot_services:
        return ""
    net = [s for s in r.boot_services if s.get("network")]
    local = [s for s in r.boot_services if not s.get("network")]
    def chip(s: dict[str, Any]) -> str:
        role = f'<small>{_e(s.get("role", ""))}</small>' if s.get("role") else ""
        return (f'<li class="{"net" if s.get("network") else ""}" title="{_e(s.get("script", ""))} '
                f'line {_e(s.get("line", ""))}: {_e(s.get("command", ""))}"><code>{_e(s.get("name", ""))}</code>{role}</li>')
    return (f'<div class="boot"><h4>Started at boot</h4><p class="muted">From the startup scripts: '
            f'{len(net)} network-facing, {len(local)} local. Each one is attack surface to justify.</p>'
            f'<ul class="svc">{"".join(chip(s) for s in net)}{"".join(chip(s) for s in local)}</ul></div>')


def _binaries(r: Report) -> str:
    summary = r.binaries.get("summary") or {}
    if not summary:
        return ""
    cols = (("pie", "PIE"), ("nx", "Non-exec stack"), ("relro", "Full RELRO"),
            ("canary", "Stack protector"), ("fortify", "Fortify"))
    head = "".join(f'<th scope="col" class="num">{t}</th>' for _, t in cols)
    body = ""
    for origin in ("Your code", "QNX"):
        row = summary.get(origin)
        if not row:
            continue
        n = row.get("binaries", 0)
        cells = "".join(
            f'<td class="num{" gap" if row.get(k, 0) < n else ""}">{row.get(k, 0)}<small>/{n}</small></td>'
            for k, _ in cols)
        body += (f'<tr><th scope="row">{_e(origin)}<small>{n} {"binary" if n == 1 else "binaries"}</small>'
                 f'</th>{cells}</tr>')
    return (f'<div class="table-wrap bin-wrap"><table><caption>Exploit mitigations in every ELF binary. Gaps in your '
            f'own binaries are listed above (QSP-H008); QNX\'s binaries are summarised, since you cannot rebuild them.'
            f'</caption><thead><tr><th scope="col">Built by</th>{head}</tr></thead><tbody>{body}</tbody></table></div>')


def _hardening(r: Report) -> str:
    if not r.hardening:
        body = '<p class="empty">No hardening findings in the startup scripts, SSH configuration, accounts or file permissions.</p>'
    else:
        items = []
        for h in r.hardening:
            sev = h.get("severity", "low")
            sev_cls = {"high": "high", "medium": "medium"}.get(sev, "low")
            items.append(
                f'<li><div class="h-head"><span class="sev {sev_cls}">{_e(sev.capitalize())}</span>'
                f'<b>{_e(h.get("title", ""))}</b><code class="h-id">{_e(h.get("id", ""))}</code></div>'
                f'<p class="h-loc"><code>{_e(h.get("location", ""))}</code></p>'
                f'<p>{_e(h.get("evidence", ""))}</p>'
                f'<p class="h-fix">Fix: {_e(h.get("fix", ""))}</p></li>')
        body = f'<ul class="hardening">{"".join(items)}</ul>'
    return f"""<section class="wrap" aria-labelledby="hard-h"><header><div><h3 id="hard-h">Image hardening</h3>
  <p>Configuration that is common in development images and risky in a shipped device, read from the
  build output.</p></div></header>{body}{_services(r)}{_binaries(r)}</section>"""


def _lower(r: Report) -> str:
    with_findings = {f.component for f in r.findings}
    cov = "".join(
        f'<li><div><b>{_flink(_e(x.component), "comp:" + x.component) if x.component in with_findings else _e(x.component)}</b> <code>{_e(x.version or "version unknown")}</code>'
        f'<small>{_SOURCE.get(x.source, "") if x.version else _e(x.reason)}</small></div>'
        f'<span class="pill {"ok" if x.scanned else "warn"}">{"Scanned" if x.scanned else "Not scanned"}</span></li>'
        for x in r.coverage
    )
    integ = r.integrity
    def advice(kind: str) -> str:
        if "PRIVATE KEY" in kind:
            return "Every device built from this image shares this key. Generate keys on first boot instead."
        return ("Anyone with the image has this credential. Remove it, rotate it at its issuer, and load "
                "secrets at run time from protected storage.")
    secrets = "".join(
        f'<div class="secret"><b>{_e(s.kind)}</b> <code>/{_e(s.image_path.lstrip("/"))}</code>'
        + (f' <code class="muted">{_e(s.evidence)}</code>' if s.evidence else "")
        + f"<p>{_e(advice(s.kind))}</p></div>"
        for s in r.secrets
    ) or '<p class="empty">No private keys, tokens or passwords in generated or first-party files.</p>'
    return f"""<div class="wrap cols" style="padding-top:36px">
<section aria-labelledby="cov-h"><header><div><h3 id="cov-h">Scan coverage</h3>
  <p>Open-source components only. QNX's own components are not tracked in public vulnerability
  databases, so they are listed in the SBOM but not scanned.</p></div></header><ul class="list">{cov}</ul></section>
<div>
<section aria-labelledby="int-h"><header><div><h3 id="int-h">File integrity</h3>
  <p>Each file from a QNX package is compared with the SHA-512 in QNX's package record, and each
  record's ECDSA P-521 signature is verified.</p></div></header>
  <div class="integrity"><div><b>{integ.get("verified", 0)}</b><span>verified</span></div>
  <div><b>{integ.get("mismatch", 0)}</b><span>mismatched</span></div>
  <div><b>{integ.get("generated", 0) + integ.get("first-party", 0)}</b><span>added by the image build</span></div></div>
  {_signatures(r)}
</section>
<section aria-labelledby="sec-h"><header><div><h3 id="sec-h">Secrets in the image</h3></div></header>
  {secrets}</section>
</div></div>"""


def _trust(r: Report) -> str:
    """The chain the audit relies on, with this image's numbers on each link."""
    sig = r.signatures
    counts = sig.get("counts", {}) if sig.get("checked") else {}
    total_sig = sum(int(v) for v in counts.values())
    valid_sig = int(counts.get("valid", 0))
    keys = list(sig.get("signers", {}))
    integ = r.integrity
    pkg_files = integ.get("verified", 0) + integ.get("mismatch", 0)
    inv = r.inventory
    n_qnx = sum(1 for x in inv if x["origin"] == "QNX")
    n_oss = sum(1 for x in inv if x["origin"] == "Open source")
    n_own = sum(1 for x in inv if x["origin"] == "Your code")
    scanned = sum(1 for x in r.coverage if x.scanned)
    kev = r.counts()["kev"]

    def step(n: int, href: str, value: str, of: str, label: str, detail: str, ok: bool) -> str:
        tone = "ok" if ok else "warn"
        return (f'<a class="link {tone}" href="{href}"><span class="no">{n}</span>'
                f'<span class="val">{value}<small>{of}</small></span><span class="lab">{_e(label)}</span>'
                f'<span class="det">{detail}</span></a>')

    key_txt = (f"one QNX key <code>{_e(keys[0][:8])}…{_e(keys[0][-4:])}</code>" if len(keys) == 1
               else f"{len(keys)} keys" if keys else "not checked")
    return '<div class="chain" role="list">' + "".join([
        step(1, "#int-h", str(valid_sig) if counts else "–", f" / {total_sig}" if counts else "",
             "Package records signed", f"ECDSA P-521, {key_txt}",
             bool(counts) and valid_sig == total_sig and len(keys) == 1),
        step(2, "#int-h", str(integ.get("verified", 0)), f" / {pkg_files}", "Files match their records",
             "SHA-512 of every file the image takes from QNX", integ.get("mismatch", 0) == 0),
        step(3, "#inv-h", str(len(inv)), "", "Components identified",
             f"{n_qnx} QNX · {n_oss} open source · {n_own} your code", True),
        step(4, "#find-h", str(len(r.findings)), "", "Vulnerabilities matched",
             f"in {scanned} of {len(r.coverage)} open-source components · {kev} known exploited", kev == 0),
    ]) + "</div>"


def _inventory(r: Report) -> str:
    inv = r.inventory
    if not inv:
        return ""
    by = {o: sum(1 for x in inv if x["origin"] == o) for o in ("Open source", "Your code", "QNX")}
    chips = [("all", f"All {len(inv)}")] + [(o, f"{o} {n}") for o, n in by.items() if n]
    chip_html = "".join(
        f'<button class="chip" data-origin="{_e(k)}" aria-pressed="{str(k == "all").lower()}">{_e(v)}</button>'
        for k, v in chips)
    rows = []
    for x in inv:
        name = x["name"]
        short = name.removeprefix("com.qnx.qnx800.")
        desc = x["description"] if x["description"] and x["description"] != name else ""
        checks = []
        if x["integrity"] == "verified":
            checks.append('<span class="ok">Files verified</span>')
        elif x["integrity"] == "mismatch":
            checks.append('<span class="bad">Files changed</span>')
        if x["signature"] == "valid":
            checks.append('<span class="ok">Signed</span>')
        elif x["signature"]:
            checks.append(f'<span class="bad">Signature {_e(x["signature"])}</span>')
        if x["origin"] == "Open source":
            checks.append('<span class="ok">Scanned</span>' if x["cpe"] else '<span class="muted">Not scanned</span>')
        text = " ".join([name, desc, x["version"], x["origin"]]).lower()
        rows.append(
            f'<tr data-origin="{_e(x["origin"])}" data-text="{_e(text)}">'
            f'<td><b class="inv-name" title="{_e(name)}">{_e(short)}</b>'
            + (f'<small>{_e(desc)}</small>' if desc else "") + "</td>"
            f'<td><code>{_e(x["version"] or "unknown")}</code></td><td>{_e(x["origin"])}</td>'
            f'<td class="num">{x["files"]}</td><td class="checks">{" ".join(checks) or "–"}</td></tr>')
    return f"""<section class="wrap" aria-labelledby="inv-h"><header><div><h3 id="inv-h">Inventory</h3>
  <p>Everything in the image, from the SBOM: each QNX package, open-source component and file of your own,
  and how it was checked.</p></div></header>
  <div class="toolbar"><div class="chips inv-chips" role="group" aria-label="Filter inventory">{chip_html}</div>
  <label class="search"><span class="sr">Search inventory</span>
  <input id="inv-q" type="search" placeholder="Search component or version" autocomplete="off"></label></div>
  <p class="count" aria-live="polite">Showing <span id="inv-shown">{len(inv)}</span> of {len(inv)}</p>
  <div class="table-wrap inv-wrap"><table><thead><tr><th scope="col">Component</th><th scope="col">Version</th>
  <th scope="col">Origin</th><th scope="col" class="num">Files</th><th scope="col">Checks</th></tr></thead>
  <tbody id="inv-rows">{"".join(rows)}</tbody></table></div></section>"""


NAV = [("overview", "Overview"), ("fix-h", "Fix first"), ("find-h", "Findings"),
       ("hard-h", "Hardening"), ("inv-h", "Inventory"), ("int-h", "Integrity")]


def render(r: Report, generated_at: str) -> str:
    upgrades = plan(r.findings)
    scanner = f", scanned with {_e(r.scanner)}" if r.scanner else ""
    policy = f"<li>Release policy: {_e(r.policy)}</li>" if r.policy else ""
    nav = "".join(f'<a href="#{a}">{_e(t)}</a>' for a, t in NAV)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Security report: {_e(r.image)}</title><style>{CSS}</style></head>
<body>
<header class="mast"><div class="wrap">
  <div class="brand"><div class="mark" aria-hidden="true"></div>
    <div><h1>Image security report</h1><p>{_e(r.image)}</p></div></div>
  <dl><div><dt>SDP</dt><dd>{_e(r.sdp)}</dd></div><div><dt>Audited</dt><dd>{_e(generated_at)}</dd></div></dl>
  <button class="theme" id="theme" type="button" aria-pressed="false">Dark theme</button>
</div></header>
<nav class="sections" aria-label="Report sections"><div class="wrap">{nav}</div></nav>
<main>
{_verdict(r)}
<section class="wrap figs" aria-label="How the audit establishes trust">{_trust(r)}</section>
{_plan(upgrades, len(r.findings))}
{_findings(r, upgrades)}
{_hardening(r)}
{_inventory(r)}
{_lower(r)}
</main>
<footer class="method wrap"><h3>About this report</h3><ul>
<li>Findings match component versions against public advisories. QNX may backport fixes without changing
version numbers, so confirm a finding applies to this image before acting on it.</li>
<li>Known exploited: listed in CISA's Known Exploited Vulnerabilities catalog. Exploit chance: the EPSS
probability of exploitation in the next 30 days.</li>
{policy}
<li>Generated by qnx-security-pipeline {_e(r.tool_version)}{scanner}.</li></ul></footer>
<script>{JS}</script>
</body></html>
"""
