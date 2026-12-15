"use strict";

const $ = (id) => document.getElementById(id);
let currentLocation = "";
let lastToast = 0;
let scans = {};                 // server-side scan status: running / started / finished / found / new
const pending = new Set();      // scans this page started and is waiting for
let netFilter = "live";         // live | all
let netQuery = "";
let hostScope = "current";      // current | other
let lastNetworks = [];
let netExpanded = false;        // Wi‑Fi list: first 10 by default

function sigColor(p){
  if(p>=70) return "var(--green)";
  if(p>=45) return "var(--amber)";
  if(p>=25) return "var(--red)";
  return "#7a3a2a";
}

function spark(values){
  if(!values || !values.length) return "";
  const w=140, h=22, n=values.length;
  const step = n>1 ? w/(n-1) : w;
  const pts = values.map((v,i)=>{
    const x=(i*step).toFixed(1);
    const y=(h - (Math.max(0,Math.min(100,v))/100)*(h-2) - 1).toFixed(1);
    return `${x},${y}`;
  }).join(" ");
  const last = values[values.length-1];
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
    <polyline points="${pts}" fill="none" stroke="${sigColor(last)}" stroke-width="1.6"/>
  </svg>`;
}

function toast(msg, kind="trophy"){
  const t=$("toast");
  t.textContent=(kind==="trophy"?"🏆 ":"")+msg;
  t.className="toast show"+(kind==="trophy"?"":" "+kind);
  clearTimeout(lastToast);
  lastToast=setTimeout(()=>t.classList.remove("show"), kind==="trophy"?3200:4200);
}

function fmtAge(ts){
  const s = Math.max(0, Date.now()/1000 - ts);
  if(s<60) return Math.round(s)+"с";
  if(s<3600) return Math.round(s/60)+"м";
  return Math.round(s/3600)+"ч";
}

async function jget(url){ const r=await fetch(url); return r.json(); }
async function jpost(url,body){
  const r=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify(body||{})});
  return r.json();
}

async function refreshState(){
  const s = await jget("/api/state");
  const b = s.bjorn;
  const face=$("face");
  face.textContent=b.face;
  face.className="face "+b.mood;
  $("rank").textContent=b.rank;
  $("xpfill").style.width=b.progress.pct+"%";
  $("xptext").textContent=`чин ${b.level} из ${b.levels} · ${b.xp} опыта · ${fmtUptime(b.uptime)}`;
  $("xptext").title="Опыт копится за сканы и находки; когда полоска заполнится — новый чин. «В дозоре» — сколько Bjorn уже работает.";
  $("rank").title="Твой нынешний чин";
  const MOOD={hunting:["в дозоре","Bjorn сейчас сканирует эфир и сеть"],
              excited:["нашёл новое!","Только что нашлось новое: сеть, устройство или точка съёмки"],
              resting:["отдыхает","Больше двух минут ничего не происходило — сканы идут по расписанию"],
              idle:["ждёт","Между сканами — ждёт следующего"]};
  const m=MOOD[b.mood]||["",""];
  $("mood").textContent=m[0]; $("mood").className="mood "+b.mood;
  $("facebox").title="Настроение Bjorn: "+m[0]+" — "+m[1]+". Это просто характер, не тревога: проблемы — на вкладке «Обзор».";
  $("rankRune").textContent=b.rune; $("rankLvl").textContent=b.level;
  renderPath(b);
  $("netCount").textContent=`${s.stats.live_networks} в эфире / ${s.stats.networks}`;
  $("hostCount").textContent=s.stats.hosts;
  $("otherCount").textContent=s.stats.other_hosts;
  $("navHosts").textContent=s.stats.hosts||"";
  renderWatchBrief(s.watch);
  scans=s.scans||{};
  updateScanUI();
  renderNetInfo(s.net);
  currentLocation = s.location||"";
  highlightChips();
  renderAch(b);
  (s.fx||[]).forEach(playFx);

  lastState=s; renderNote(s);
  lastState=s; renderOverview();
}

function fmtUptime(sec){
  const h=Math.floor(sec/3600), m=Math.floor((sec%3600)/60);
  if(h) return `${h}ч ${m}м в дозоре`;
  return `${m}м в дозоре`;
}

// ---- путь воина и значки ----
const rendered={};
function once(key, data, fn){            // re-render only on change: CSS animations don't restart every poll
  const j=JSON.stringify(data);
  if(rendered[key]===j) return;
  rendered[key]=j; fn();
}

function renderPath(b){
  const p=b.progress, cur=b.ladder[b.level-1], nxt=b.ladder[b.level];
  $("pathStat").textContent=`чин ${b.level} из ${b.levels}`;
  once("hero",[b.level,b.xp,p.pct],()=>{
    $("rankHero").innerHTML=`
      <div class="medal" style="--p:${p.pct}"><span>${esc(cur.rune)}</span><b>LVL ${b.level}</b></div>
      <div class="hero-txt">
        <div class="norse">${esc(cur.norse)}</div>
        <div class="title">${esc(cur.title)}</div>
        <div class="flavor">«${esc(cur.flavor)}»</div>
        <div class="bigbar"><i style="width:${p.pct}%"></i></div>
        <div class="next">${nxt?`<b>${b.xp}</b> XP · ещё <b>${p.to_next}</b> XP до «${esc(nxt.title)}» ${esc(nxt.rune)}`
                              :`<b>${b.xp}</b> XP · вершина лестницы. Ты — легенда.`}</div>
      </div>`;
  });
  once("ladder",b.ladder.map(r=>r.state),()=>{
    $("ladder").innerHTML=b.ladder.map((r,i)=>`
      <div class="step ${r.state}" title="${esc(r.norse)} — ${esc(r.title)}\n«${esc(r.flavor)}»">
        <div class="node">${esc(r.rune)}</div>
        <div class="nm">${esc(r.title)}</div>
        <div class="xp">${r.xp?r.xp+" XP":"старт"}</div>
      </div>`).join("");
    const c=$("ladder").querySelector(".current");
    if(c) $("ladder").scrollLeft=c.offsetLeft-$("ladder").clientWidth/2+c.clientWidth/2;
  });
}

const TIER_ORDER=["bronze","silver","gold","legend"];
let lastState=null;
function renderNote(s){
  // the location permission matters only for scanning the air: everything else (devices, traffic, router, watch) works without it
  const loc=s.note_kind==="location";
  const note=$("note");
  if(s.note&&(!loc||view==="air")){
    $("noteText").textContent="⚠ "+s.note+(loc?" Без него не работает только эта вкладка — устройства, трафик, роутер и дозор от него не зависят.":"");
    note.classList.remove("hidden"); }
  else note.classList.add("hidden");
  $("openLoc").classList.toggle("hidden", !loc);
}
let achFilter="all";
function renderAch(b){
  $("achCount").textContent=`${b.ach_got} / ${b.ach_total}`;
  const open=b.achievements.filter(a=>!a.done).sort((x,y)=>y.pct-x.pct)[0];
  $("achNext").textContent=open?`ближе всего: ${open.title} — ${open.pct}%`:"всё собрано!";
  const TIER=["Бронза","Серебро","Золото","Легенда"];
  once("ach",[b.achievements.map(a=>[a.tier,a.value,a.pct]),b.secrets.map(x=>x.unlocked),achFilter],()=>{
    const cnt={bronze:0,silver:0,gold:0,legend:0};
    b.achievements.forEach(a=>{ if(a.tier_id&&cnt[a.tier_id]!==undefined) cnt[a.tier_id]++; });
    const sGot=b.secrets.filter(x=>x.unlocked).length;
    const pct=b.ach_total?Math.round(100*b.ach_got/b.ach_total):0;
    $("achSide").innerHTML=`
      <div class="temblem"><svg viewBox="0 0 120 120" aria-hidden="true">
        <circle cx="60" cy="60" r="52" class="tring"/><circle cx="60" cy="60" r="52" class="tarc" stroke-dasharray="${(3.267*pct).toFixed(1)} 400" transform="rotate(-90 60 60)"/>
        <path d="M60 22 L60 98 M60 40 L82 26 M60 58 L82 44" class="trune"/></svg>
        <div class="tpct">${pct}%</div></div>
      <div class="ttotal">${b.ach_got} <small>из ${b.ach_total}</small></div>
      <div class="tcap">ступеней значков получено</div>
      <div class="ttiers">
        <div class="tt legend"><i></i>Легенда<b>${cnt.legend}</b></div>
        <div class="tt gold"><i></i>Золото<b>${cnt.gold}</b></div>
        <div class="tt silver"><i></i>Серебро<b>${cnt.silver}</b></div>
        <div class="tt bronze"><i></i>Бронза<b>${cnt.bronze}</b></div>
        <div class="tt secret"><i></i>Тайные<b>${sGot} / ${b.secrets.length}</b></div>
      </div>`;
    const list=b.achievements.filter(a=>achFilter==="all"||(achFilter==="got"&&a.tier>0)||(achFilter==="todo"&&!a.done))
      .sort((x,y)=>(y.tier>0)-(x.tier>0)||y.tier-x.tier||y.pct-x.pct);
    $("ach").innerHTML=achFilter==="secret"?"":list.map(a=>{
      const pips=a.tiers>1?Array.from({length:a.tiers},(_,i)=>`<span class="pip ${i<a.tier?"p"+(i+1):""}"></span>`).join(""):"";
      return `<div class="trow ${a.tier_id?"t-"+a.tier_id:"locked"} ${a.done?"done":""}">
        <div class="tico"><span>${a.icon}</span></div>
        <div class="tbody">
          <div class="tname">${esc(a.title)}${a.tier_name?`<span class="tn">${esc(a.tier_name)}</span>`:""}</div>
          <div class="tdesc">${esc(a.what)}</div>
          ${pips?`<div class="pips">${pips}</div>`:""}
        </div>
        <div class="tprog">
          <div class="tval">${a.done?"✔ собрано":`${a.value} / ${a.target}`}</div>
          <div class="abar"><i style="width:${a.pct}%"></i></div>
          <div class="txp">${a.done?"максимум":`+${a.next_xp} XP${a.tiers>1&&TIER[a.tier]?" · "+TIER[a.tier]:""}`}</div>
        </div></div>`;
    }).join("")||(achFilter==="secret"?"":`<div class="empty">Здесь пока пусто.</div>`);
    $("secrets").innerHTML=(achFilter==="all"||achFilter==="secret"||achFilter==="got")?b.secrets
      .filter(x=>achFilter!=="got"||x.unlocked).map(x=>`
      <div class="trow t-secret ${x.unlocked?"done":"locked"}">
        <div class="tico"><span>${x.unlocked?x.icon:"?"}</span></div>
        <div class="tbody"><div class="tname">${esc(x.title)}<span class="tn">тайный</span></div><div class="tdesc">${esc(x.desc)}</div></div>
        <div class="tprog"><div class="tval">${x.unlocked?"✔ открыт":"скрыт"}</div></div></div>`).join(""):"";
  });
  if(!renderAch.bound){ renderAch.bound=true;
    document.querySelectorAll("#achFilter button").forEach(x=>x.onclick=()=>{
      achFilter=x.dataset.v; document.querySelectorAll("#achFilter button").forEach(y=>y.classList.toggle("on",y===x));
      if(lastState) renderAch(lastState.bjorn); }); }
}

// ---- эффекты: всплывашки значков и церемония чина ----
const cerQueue=[]; let cerOpen=false; let popDelay=0;
function playFx(f){
  if(f.type==="achievement") showPop(f);
  else { cerQueue.push(f); if(!cerOpen) nextCeremony(); }
}
function showPop(f){
  const wait=popDelay; popDelay+=900; setTimeout(()=>popDelay=Math.max(0,popDelay-900),900);
  setTimeout(()=>{
    const el=document.createElement("div");
    el.className="pop t-"+(f.tier||"gold");
    el.innerHTML=`<div class="pm">${f.icon}</div><div>
      <div class="pk">${f.tier==="secret"?"Тайный значок":"Значок · "+esc(f.tier_name||"")}</div>
      <div class="pt">${esc(f.title)}</div><div class="pd">${esc(f.desc||"")}</div>
      <div class="px">+${f.xp} XP</div></div>`;
    el.onclick=()=>el.classList.add("out");
    $("achPop").appendChild(el);
    chime(f.tier==="legend"||f.tier==="secret"?3:2);
    setTimeout(()=>{ el.classList.add("out"); setTimeout(()=>el.remove(),450); }, 5200);
  }, wait);
}
function nextCeremony(){
  const f=cerQueue.shift();
  if(!f){ cerOpen=false; $("ceremony").classList.add("hidden"); return; }
  cerOpen=true;
  const box=$("ceremony"); box.classList.remove("hidden");
  // restart CSS animations
  const inner=box.querySelector(".cer-box"); inner.style.animation="none"; inner.offsetHeight; inner.style.animation="";
  const r=$("cerRune"); r.style.animation="none"; r.offsetHeight; r.style.animation="";
  if(f.type==="level_up"){
    $("cerKicker").textContent=`Новый чин · LVL ${f.level}`;
    $("cerRune").textContent=f.rune; $("cerNorse").textContent=f.norse; $("cerTitle").textContent=f.title;
    $("cerFlavor").textContent=`«${f.flavor}»`;
    $("cerList").innerHTML=`<div>прежде: ${esc(f.from)}<span class="x">→ ${esc(f.title)}</span></div>`;
  } else {
    $("cerKicker").textContent="Скальды пересчитали твои заслуги";
    $("cerRune").textContent=f.rune; $("cerNorse").textContent=`Лестница из 12 чинов · ты на ${f.level}-м`;
    $("cerTitle").textContent=f.title;
    $("cerFlavor").textContent=`За уже сделанное: значков — ${f.items.length}, +${f.xp} XP`;
    $("cerList").innerHTML=f.items.map((i,n)=>`<div style="animation-delay:${.35+n*.12}s">
      <span>${i.icon}</span><span><b>${esc(i.title)}</b> · ${esc(i.tier_name)}</span><span class="x">+${i.xp}</span></div>`).join("");
  }
  confetti(); chime(4);
}
$("cerOk").onclick=nextCeremony;
$("ceremony").addEventListener("click",e=>{ if(e.target.id==="ceremony"||e.target.id==="confetti") nextCeremony(); });
document.addEventListener("keydown",e=>{ if(cerOpen&&(e.key==="Escape"||e.key==="Enter")){ e.preventDefault(); e.stopImmediatePropagation(); nextCeremony(); } }, true);
$("rankBadge").onclick=()=>showView("path");

function confetti(){
  const cv=$("confetti"), ctx=cv.getContext("2d");
  if(matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  cv.width=innerWidth*devicePixelRatio; cv.height=innerHeight*devicePixelRatio; ctx.scale(devicePixelRatio,devicePixelRatio);
  const cols=["#f0c75e","#e0a63c","#8fbf5a","#c3ccd6","#b48cff","#d2663f"];
  const parts=Array.from({length:180},()=>({x:innerWidth/2,y:innerHeight*.42,vx:(Math.random()-.5)*16,vy:-Math.random()*15-4,
    s:Math.random()*7+4,r:Math.random()*6,vr:(Math.random()-.5)*.3,c:cols[Math.random()*cols.length|0],rune:Math.random()<.12}));
  const t0=performance.now();
  (function frame(t){
    const dt=Math.min(2,(t-(frame.l||t))/16.7); frame.l=t;
    ctx.clearRect(0,0,innerWidth,innerHeight);
    parts.forEach(p=>{ p.vy+=.35*dt; p.vx*=.99; p.x+=p.vx*dt; p.y+=p.vy*dt; p.r+=p.vr*dt;
      ctx.save(); ctx.translate(p.x,p.y); ctx.rotate(p.r); ctx.fillStyle=p.c;
      if(p.rune){ ctx.font=`${p.s*2.4}px serif`; ctx.fillText("ᚱ",0,0); } else ctx.fillRect(-p.s/2,-p.s/4,p.s,p.s/2);
      ctx.restore(); });
    if(t-t0<4200) requestAnimationFrame(frame); else ctx.clearRect(0,0,innerWidth,innerHeight);
  })(t0);
}

let actx=null;
function chime(n){                       // short rising horn-like arpeggio, quiet
  try{
    actx=actx||new (window.AudioContext||window.webkitAudioContext)();
    if(actx.state==="suspended") return;   // browser blocks sound until the first click — fine
    [392,523.25,659.25,783.99].slice(0,n).forEach((f,i)=>{
      const o=actx.createOscillator(), g=actx.createGain(), t=actx.currentTime+i*.11;
      o.type="triangle"; o.frequency.value=f; g.gain.setValueAtTime(0,t);
      g.gain.linearRampToValueAtTime(.06,t+.02); g.gain.exponentialRampToValueAtTime(.0001,t+.5);
      o.connect(g).connect(actx.destination); o.start(t); o.stop(t+.55);
    });
  }catch(e){}
}
document.addEventListener("click",()=>{ try{ actx=actx||new (window.AudioContext||window.webkitAudioContext)(); actx.resume(); }catch(e){} },{once:true});

// /?demo=1 — показать все эффекты без ожидания
if(new URLSearchParams(location.search).has("demo")){
  setTimeout(()=>{
    playFx({type:"achievement",icon:"🗺",title:"Картограф",tier:"gold",tier_name:"Золото",desc:"Уникальных точек доступа: 50",xp:120});
    playFx({type:"achievement",icon:"👁",title:"Тень в эфире",tier:"secret",tier_name:"Тайная",desc:"Заметить скрытую сеть",xp:60});
    playFx({type:"level_up",level:7,rune:"ᚷ",norse:"Berserkr",title:"Берсерк",flavor:"Открытый порт? Не в твоей сети.",from:"Дружинник"});
  },1200);
}

function renderNetInfo(net){
  const el=$("netInfo");
  if(!net){ el.innerHTML="Не подключён к домашнему роутеру — устройства искать негде."; return; }
  el.innerHTML=`Роутер сейчас: <b>${esc(net.gateway||"?")}</b>`+
    (net.gateway_mac?` <span class="mac">${esc(net.gateway_mac)}</span>`:"")+` · подсеть <b>${esc(net.cidr)}</b>`;
}

// ---- scanning ----
const SCAN_LABEL={all:"Пересканировать всё",wifi:"Wi‑Fi",lan:"Устройства",ports:"Порты"};

function isRunning(kind){
  if(kind==="all") return pending.has("all") || !!(scans.wifi?.running && scans.lan?.running);
  if(pending.has(kind) || scans[kind]?.running) return true;
  return kind!=="ports" && pending.has("all");     // «всё» = Wi‑Fi + устройства
}

function updateScanUI(){
  document.querySelectorAll("button[data-kind]").forEach(b=>{
    const k=b.dataset.kind, busy=isRunning(k);
    b.classList.toggle("busy",busy);
    b.disabled=busy;
    const lbl=b.querySelector(".lbl");
    if(b.classList.contains("mini")){ lbl.textContent=busy?"":"⟳"; return; }
    let txt=SCAN_LABEL[k];
    if(busy){
      const st=k==="all"?scans.lan:scans[k];
      const sec=st?.running&&st.started?Math.round(Date.now()/1000-st.started):0;
      txt=`${k==="ports"?"Проверяю":"Сканирую"}…${sec>=2?` ${sec}с`:""}`;
    }
    lbl.textContent=txt;
  });
  stamp("wifiStamp", scans.wifi, "Wi‑Fi");
  stamp("lanStamp", scans.lan, "устройства");
}

function stamp(id, st, what){
  const el=$(id);
  if(!st) return;
  el.classList.toggle("busy", !!st.running);
  if(st.running) el.textContent="сканирую…";
  else if(st.finished) el.textContent=`обновлено ${fmtAge(st.finished)} назад`;
  else el.textContent=`${what} ещё не сканировались`;
}

function summary(kind, r){
  const part=(name,x,unit)=>{
    if(!x) return "";
    if(x.error) return `${name}: ошибка`;
    return `${name}: ${x.found} ${unit}`+(x.new?`, новых ${x.new}`:"");
  };
  if(kind==="all") return [part("Wi‑Fi",r.wifi,"сетей"),part("Устройства",r.lan,"в сети")].filter(Boolean).join(" · ");
  if(kind==="wifi") return part("Wi‑Fi",r,"точек");
  if(kind==="lan") return part("Устройства",r,"в сети");
  if(kind==="ports") return `Порты: проверено ${r.checked}, опасных ${r.risky}`;
}

async function runScan(kind){
  if(isRunning(kind)) return;
  pending.add(kind);
  updateScanUI();
  try{
    const r = kind==="ports" ? await jpost("/api/ports",{}) : await jpost("/api/scan",{kind});
    if(r.error) toast("Не получилось: "+r.error,"err");
    else{
      toast(summary(kind,r),"info");
      if(kind==="lan"||kind==="all") setHostScope("current");
    }
  }catch(e){ toast("Сервер не ответил","err"); }
  finally{
    pending.delete(kind);
    await Promise.all([tick(), refreshHosts()]);
  }
}

// ---- networks ----
async function refreshNetworks(){
  const d = await jget("/api/networks");
  lastNetworks=d.networks;
  renderNetworks();
}

function renderNetworks(){
  const el=$("networks");
  const q=netQuery.toLowerCase();
  const list=lastNetworks.filter(n=>(netFilter==="all"||n.live) &&
    (!q || [n.ssid,n.bssid,n.auth,n.band,n.channel&&("ch "+n.channel)].some(v=>String(v||"").toLowerCase().includes(q))));
  if(!lastNetworks.length){
    el.innerHTML=`<div class="empty">Пока тихо. Жду первых сетей…<br><button data-kind="wifi"><span class="spin"></span><span class="lbl">Wi‑Fi</span></button></div>`;
    wireScanButtons(el); updateScanUI(); return;
  }
  if(!list.length){
    el.innerHTML=`<div class="empty">${q?"Ничего не нашлось по «"+esc(netQuery)+"».":"Сейчас ни одной сети не слышно — попробуй пересканировать или покажи «Все за всё время»."}</div>`;
    return;
  }
  const now=Date.now()/1000;
  const LIMIT=10, cut=!netExpanded && !q && list.length>LIMIT+2;
  const shown=cut?list.slice(0,LIMIT):list;
  el.innerHTML = shown.map(n=>{
    const p=n.signal||0;
    const name = n.ssid ? esc(n.ssid) : "<i>(скрытая сеть)</i>";
    const bits=[];
    if(n.band) bits.push(`<span class="badge">${esc(n.band)}</span>`);
    if(n.channel) bits.push(`<span class="badge">ch ${n.channel}</span>`);
    if(n.auth) bits.push(`<span class="badge">${esc(n.auth)}</span>`);
    const fresh = now-(n.first_seen||0) < 12;
    return `<div class="net ${n.live?"":"stale"} ${fresh?"fresh":""}">
      <div class="nm">${name}${n.live?"":` <span class="badge">не в эфире</span>`}</div>
      <div class="sub">${esc(n.bssid)} ${bits.join(" ")} · ${fmtAge(n.last_ts)} назад</div>
      <div class="right">
        <div class="sig">
          <div class="sigbar"><div class="sigfill" style="width:${p}%;background:${sigColor(p)}"></div></div>
          <span class="sigpct">${p}%</span>
        </div>
        ${spark(n.spark)}
      </div>
    </div>`;
  }).join("") + (list.length>LIMIT+2 && !q
    ? `<button class="ghost more" id="netMore">${cut?`Показать ещё ${list.length-LIMIT} ▾`:"Свернуть ▴"}</button>` : "");
  const more=$("netMore"); if(more) more.onclick=()=>{ netExpanded=!netExpanded; renderNetworks(); };
}

async function refreshSurvey(){
  const d = await jget("/api/survey");
  const el=$("survey");
  if(!d.locations.length){
    el.innerHTML=`<div class="hint">Нет отмеченных точек. Впиши название места сверху, нажми «Отметить», пройди туда.</div>`;
    return;
  }
  let html="<table><thead><tr><th>Сеть \\ Точка</th>";
  d.locations.forEach(l=>html+=`<th>${esc(l)}</th>`);
  html+="</tr></thead><tbody>";
  d.ssids.forEach(ssid=>{
    html+=`<tr><td class="ssid">${esc(ssid)}</td>`;
    d.locations.forEach(l=>{
      const c=d.cells[`${l}||${ssid}`];
      if(c){ html+=`<td class="cell" style="color:${sigColor(c.best)}">${c.best}%</td>`; }
      else html+=`<td style="color:var(--dim)">—</td>`;
    });
    html+="</tr>";
  });
  html+="</tbody></table>";
  el.innerHTML=html;

  // location quick-chips
  const chips=$("locChips");
  chips.innerHTML = d.locations.map(l=>
    `<span class="chip ${l===currentLocation?'active':''}" data-loc="${esc(l)}">${esc(l)}</span>`).join("");
  chips.querySelectorAll(".chip").forEach(c=>
    c.onclick=()=>setLocation(c.dataset.loc));
}

function highlightChips(){
  document.querySelectorAll("#locChips .chip").forEach(c=>
    c.classList.toggle("active", c.dataset.loc===currentLocation));
}

function ipKey(ip){ return (ip||"").split(".").map(n=>("00"+n).slice(-3)).join("."); }

function setHostScope(v){
  hostScope=v;
  document.querySelectorAll("#hostScope button").forEach(b=>b.classList.toggle("on",b.dataset.v===v));
  $("forgetOther").classList.toggle("hidden", v!=="other");
}

async function refreshHosts(){
  const d = await jget("/api/hosts?scope="+hostScope);
  const el=$("hosts");
  $("otherCount").textContent=d.other_count;
  if(!d.hosts.length){
    el.innerHTML = hostScope==="other"
      ? `<div class="empty">Устройств за другими роутерами нет.</div>`
      : `<div class="empty">За этим роутером устройства ещё не искали.<br><button data-kind="lan"><span class="spin"></span><span class="lbl">⌂ Устройства</span></button></div>`;
    wireScanButtons(el); updateScanUI(); return;
  }
  const now=Date.now()/1000;
  const lvl={high:0,medium:1,info:2};
  d.hosts.sort((a,b)=>{
    const ra=Math.min(3,...(a.ports||[]).map(p=>lvl[p.level])), rb=Math.min(3,...(b.ports||[]).map(p=>lvl[p.level]));
    return (b.online-a.online) || (a.trusted-b.trusted) || (ra-rb) || ipKey(a.ip).localeCompare(ipKey(b.ip));
  });
  el.innerHTML=d.hosts.map(h=>{
    const who = h.name || h.hostname || h.router_name || "без имени";
    const tags=[];
    if(h.guess&&h.guess.type!=="unknown") tags.push(`<span class="tag kind" title="${esc("Предположение ("+h.guess.confidence+" уверенность): "+h.guess.why.join("; "))}">${h.guess.icon} ${esc(h.guess.label)}</span>`);
    if(hostScope==="current") tags.push(h.online?`<span class="tag on">● в сети</span>`:`<span class="tag off">не ответил</span>`);
    tags.push(h.trusted?`<span class="tag mine">своё</span>`:`<span class="tag unk">незнакомое</span>`);
    if(h.rule==="watch") tags.push(`<span class="tag rnd" title="Сообщать, когда появляется в сети и пропадает">слежу</span>`);
    if(h.rule==="mute") tags.push(`<span class="tag off" title="Тревоги по этому устройству не идут в Telegram">без Telegram</span>`);
    if(h.random_mac) tags.push(`<span class="tag rnd" title="Устройство меняет MAC (частный адрес Wi‑Fi) — после смены покажется новым">случайный MAC</span>`);
    if(now-(h.first_seen||0) < 86400) tags.push(`<span class="tag new">новое · ${fmtAge(h.first_seen)}</span>`);
    let ports;
    if(h.ports===null || h.ports===undefined) ports=`<span class="port info">порты не проверялись</span>`;
    else if(!h.ports.length) ports=`<span class="port info">открытых портов из списка нет</span>`;
    else ports=h.ports.map(p=>`<span class="port ${p.level}" title="${esc(p.note)}">${p.port} ${esc(p.service)}</span>`).join("");
    const other=hostScope==="other";
    return `<div class="host ${h.trusted?'':'untrusted'} ${!other&&!h.online?'offline':''}">
      <div class="row1">
        <div><span class="who">${esc(who)}</span>${tags.join("")}</div>
        <div class="tools">
          <button data-act="name" data-mac="${esc(h.mac)}" data-name="${esc(h.name||"")}" title="Подписать устройство">имя</button>
          <button data-act="rule" data-mac="${esc(h.mac)}" data-v="${esc(h.rule||"")}" title="Правило: ${h.rule==="watch"?"сообщать о приходе и уходе":h.rule==="mute"?"не слать в Telegram":"как у всех"} — нажми, чтобы сменить">правило</button>
          <button data-act="trust" data-mac="${esc(h.mac)}" data-v="${h.trusted?0:1}" title="${h.trusted?'Снять отметку «своё»':'Отметить как своё'}">${h.trusted?'не своё':'своё'}</button>
          ${other?`<button data-act="forget" data-mac="${esc(h.mac)}" title="Забыть устройство">забыть</button>`
                 :`<button data-act="ports" data-ip="${esc(h.ip||"")}" title="Проверить порты этого устройства">порты</button>`}
        </div>
      </div>
      <div><span class="ip">${esc(h.ip||"?")}</span> <span class="mac">${esc(h.mac||"")}${h.hostname&&h.name?` · ${esc(h.hostname)}`:""} · был ${fmtAge(h.last_seen)} назад</span></div>
      <div class="ports">${ports}</div>
    </div>`;
  }).join("");
  el.querySelectorAll("button[data-act]").forEach(b=>b.onclick=()=>hostAction(b));
}

async function hostAction(b){
  const act=b.dataset.act;
  if(act==="name"){
    const v=prompt(tr("Как назвать устройство?"), b.dataset.name||"");
    if(v===null) return;
    await jpost("/api/host",{mac:b.dataset.mac,name:v});
  } else if(act==="trust"){
    await jpost("/api/host",{mac:b.dataset.mac,trusted:b.dataset.v==="1"});
  } else if(act==="rule"){
    const next={"":"watch",watch:"mute",mute:""}[b.dataset.v||""];
    await jpost("/api/host",{mac:b.dataset.mac,rule:next});
    toast({watch:"Сообщу, когда появится и пропадёт",mute:"По этому устройству — без Telegram","":"Правило как у всех"}[next],"info");
  } else if(act==="forget"){
    if(!confirm(tr("Забыть это устройство? Подпись и отметка «своё» пропадут."))) return;
    await jpost("/api/hosts/forget",{mac:b.dataset.mac});
  } else if(act==="ports"){
    b.textContent="…"; b.disabled=true;
    await jpost("/api/ports",{ip:b.dataset.ip});
  }
  await Promise.all([refreshHosts(),refreshState(),refreshEvents()]);
}

async function refreshChannels(){
  const d = await jget("/api/channels");
  const el=$("channels");
  el.innerHTML=["2.4 GHz","5 GHz"].map(band=>{
    const b=d[band];
    if(!b || !b.aps) return `<div class="band"><h3>${band}</h3><div class="hint">сетей не видно</div></div>`;
    const max=Math.max(1,...b.channels.map(c=>c.load));
    const rows=b.channels.map(c=>`<div class="chrow ${c.channel===b.best?'best':''}" title="${esc(c.ssids.join(", "))}">
      <span>ch ${c.channel}</span>
      <div class="chbar"><div class="chfill" style="width:${Math.round(100*c.load/max)}%"></div></div>
      <span>${c.aps} AP${c.overlap?` +${c.overlap}`:""}</span></div>`).join("");
    return `<div class="band"><h3>${band} · точек ${b.aps} · свободнее всего: <b>ch ${b.best}</b></h3>${rows}</div>`;
  }).join("");
}

async function refreshEvents(){
  const d = await jget("/api/events");
  lastEvents=d.events; renderOverview();
  $("events").innerHTML=d.events.map(e=>{
    const t=new Date(e.ts*1000).toLocaleTimeString();
    return `<div class="ev kind-${esc(e.kind)}"><span class="ts">${t}</span><span class="tx">${esc(e.text)}</span></div>`;
  }).join("");
}

async function setLocation(label){
  await jpost("/api/location",{label});
  currentLocation=label;
  $("locInput").value=label;
  highlightChips();
}

function esc(s){
  return String(s==null?"":s).replace(/[&<>"']/g,m=>(
    {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[m]));
}

// ---- разделы: каждая вкладка показывает только свою группу карточек ----
const VIEWS=["overview","watch","net","router","air","log","path","settings"];
let view="overview";
function viewOf(el){ const v=el&&el.closest("[data-view]"); return v?v.dataset.view.split(" ")[0]:null; }
function showView(v, target){
  if(!VIEWS.includes(v)) v="overview";
  view=v;
  document.querySelectorAll("[data-view]").forEach(el=>el.classList.toggle("offview", !el.dataset.view.split(" ").includes(v)));
  document.querySelectorAll("#nav a").forEach(a=>{
    const on=a.dataset.go===v; a.classList.toggle("on",on);
    if(on){ a.setAttribute("aria-current","page"); const nav=$("nav"); nav.scrollLeft=a.offsetLeft-nav.clientWidth/2+a.offsetWidth/2; }
    else a.removeAttribute("aria-current");
  });
  if(history.replaceState) history.replaceState(null,"","#"+v);
  try{ localStorage.setItem("bjorn.view",v); }catch(e){}
  if(lastState) renderNote(lastState);
  if(v==="net") setTimeout(()=>{refreshTraffic();refreshSpy();},0);
  if(v==="router") setTimeout(()=>{ refreshRoutes(); },0);
  if(target && target!==document.querySelector(`[data-view="${v}"]`)) target.scrollIntoView({block:"start"});
  else scrollTo(0,0);
}
(function views(){
  const fit=()=>document.documentElement.style.setProperty("--head", $("top").offsetHeight+"px");
  fit(); addEventListener("resize",fit); new ResizeObserver(fit).observe($("top"));
  // any in-page link: a tab (#air) or a card (#secSettings) — switch to the tab that holds it
  document.addEventListener("click",e=>{
    const a=e.target.closest("a[href^='#']"); if(!a) return;
    const id=a.getAttribute("href").slice(1);
    if(a.hasAttribute("data-top")||id==="top"){ e.preventDefault(); scrollTo({top:0,behavior:"smooth"}); return; }
    if(VIEWS.includes(id)){ e.preventDefault(); showView(id); return; }
    const t=document.getElementById(id); const v=viewOf(t);
    if(v){ e.preventDefault(); showView(v,t); }
  });
  addEventListener("hashchange",()=>{
    const h=location.hash.slice(1); if(!h||h===view) return;
    if(VIEWS.includes(h)) showView(h);
    else { const t=document.getElementById(h); const v=viewOf(t); if(v) showView(v,t); }
  });
  // number keys switch tabs
  document.addEventListener("keydown",e=>{
    if(e.target.matches("input,textarea,select")||e.metaKey||e.ctrlKey||e.altKey||cerOpen) return;
    const n=parseInt(e.key,10); if(n>=1&&n<=VIEWS.length){ e.preventDefault(); showView(VIEWS[n-1]); }
  });
  let start=location.hash.slice(1);
  const legacy=start&&document.getElementById(start);         // old links like #secWatch
  if(!VIEWS.includes(start)){ try{ start=legacy?viewOf(legacy):(localStorage.getItem("bjorn.view")||"overview"); }catch(e){ start="overview"; } }
  showView(start, legacy&&!VIEWS.includes(location.hash.slice(1))?legacy:null);
})();

// ---- обзор ----
let lastEvents=[], lastProblems=null;
const SEV_ICON={bad:"✕",warn:"!",info:"i"};
const FIND_ICON={network:"📶",device:"📱",port:"🔓",beacon:"📡",conn:"🔌",contact:"🕵",alert:"🚨"};
const ACT_NAME={new:"новое",back:"вернулось",gone:"пропало",opened:"открылся",closed:"закрылся",alert:"тревога",changed:"изменилось"};

// one list of what is wrong now; the watch adds when it was found / reopened (incOpen), so nothing is listed twice
let incOpen={};
// The overview shows a line, not a report: a multi-line report becomes the list of its «• item» names;
// the full text is one click away (the row links to it).
function probBrief(t){
  if(!t.includes("\n")) return t;
  const items=t.split("\n").filter(l=>l.startsWith("•")).map(l=>l.replace(/^•\s*/,"").split(/ ← | — /)[0].trim());
  return items.length?items.join(" · "):t;
}
function renderProblems(){
  const d=lastProblems; if(!d) return;
  const c=d.counts;
  $("ovProbCount").innerHTML=(c.bad?`<span class="wchip bad">✕ ${c.bad}</span>`:"")+(c.warn?`<span class="wchip warn">! ${c.warn}</span>`:"")+
    (c.info?`<span class="wchip">i ${c.info}</span>`:"");
  once("probs",[d.problems.map(p=>[p.sev,p.title,p.detail,p.key]),Object.values(incOpen).map(i=>[i.key,i.times,i.episodes[0].opened])],()=>{
    const told=new Set();
    const when=p=>{ const i=p.key&&incOpen[p.key]; if(!i||told.has(p.key)) return ""; told.add(p.key);
      const e=i.episodes[0]; if(!e.opened) return "";
      return `<div class="pwhen">${i.times>1?`открыта снова <b>${clock(e.opened)}</b> — ${i.times}-й раз за период`:`обнаружена <b>${clock(e.opened)}</b>`} · уже ${fmtDur(Date.now()/1000-e.opened)}</div>`; };
    $("ovProblems").innerHTML=d.problems.length?d.problems.map(p=>`<a class="prob ${p.sev}" href="${esc(p.link)}">
        <span class="wst">${SEV_ICON[p.sev]}</span>
        <div class="wbody"><div class="wt">${esc(p.title)}</div>${when(p)}${p.detail?`<div class="wd">${esc(probBrief(p.detail))}</div>`:""}</div>
        <span class="parea">${esc(p.area)}</span></a>`).join("")
      :`<div class="empty good">✓ Проблем нет — в сети спокойно.</div>`;
  });
}
async function refreshProblems(){
  let d; try{ d=await jget("/api/problems"); }catch(e){ return; }
  lastProblems=d; renderOverview();
  renderProblems();
  once("recent",d.recent.map(r=>r.id),()=>{
    $("ovRecent").innerHTML=d.recent.length?d.recent.slice(0,12).map(findRow).join("")
      :`<div class="empty">За сутки ничего нового — ни устройств, ни соединений, ни маячков.</div>`;
  });
}
function findRow(r){
  const t=new Date(r.ts*1000);
  return `<div class="find a-${esc(r.action)}">
    <span class="ftime">${t.toLocaleTimeString("ru-RU",{hour:"2-digit",minute:"2-digit"})}</span>
    <span class="fic">${FIND_ICON[r.kind]||"•"}</span>
    <div class="wbody"><div class="wt">${esc(r.title)} <span class="fact">${esc(ACT_NAME[r.action]||r.action)}</span></div>
      ${r.detail?`<div class="wd">${esc(r.detail)}</div>`:""}</div></div>`;
}

// ---- история находок ----
let histView="timeline", histDays=7, histKind="", histQuery="";
async function refreshHistory(){
  let d; try{ d=await jget(`/api/history?view=${histView}&days=${histDays}&kind=${histKind}&q=${encodeURIComponent(histQuery)}`); }catch(e){ return; }
  const total=Object.values(d.counts).reduce((a,c)=>a+c.total,0);
  const fresh=Object.values(d.counts).reduce((a,c)=>a+c.new,0);
  $("histTotal").textContent=total;
  $("navFinds").textContent=fresh?`+${fresh}`:"";
  $("histKinds").innerHTML=`<button class="kchip ${histKind?"":"on"}" data-k="">Всё <b>${total}</b></button>`+
    Object.entries(d.counts).filter(([,c])=>c.total).map(([k,c])=>`<button class="kchip ${histKind===k?"on":""}" data-k="${k}">
      ${esc(c.label)} <b>${c.total}</b>${c.new?`<i>+${c.new}</i>`:""}</button>`).join("");
  $("histKinds").querySelectorAll(".kchip").forEach(b=>b.onclick=()=>{ histKind=b.dataset.k; refreshHistory(); });
  const el=$("history");
  if(!d.rows.length){ el.innerHTML=`<div class="empty">${histQuery?"Ничего не нашлось.":"За это время ничего не находилось."}</div>`; return; }
  if(histView==="catalog"){
    el.innerHTML=`<div class="cat">${d.rows.map(r=>`<div class="crow ${r.state}">
      <span class="fic">${FIND_ICON[r.kind]||"•"}</span>
      <div class="wbody"><div class="wt">${esc(r.title)}</div><div class="wd">${esc(r.detail||"")}</div></div>
      <div class="cmeta"><span>впервые ${new Date(r.first_ts*1000).toLocaleDateString("ru-RU",{day:"numeric",month:"short"})}</span>
        <span>${r.state==="present"?`был ${fmtAge(r.last_ts)} назад`:`<em>пропало</em> · ${fmtAge(r.last_ts)} назад`}</span>
        <span>×${r.seen}</span></div></div>`).join("")}</div>`;
    return;
  }
  let day="";
  el.innerHTML=d.rows.map(r=>{
    const dl=new Date(r.ts*1000).toLocaleDateString("ru-RU",{weekday:"short",day:"numeric",month:"long"});
    const head=dl!==day?`<div class="wday">${esc(dl)}</div>`:""; day=dl;
    return head+findRow(r);
  }).join("");
}
document.querySelectorAll("#histView button").forEach(b=>b.onclick=()=>{
  histView=b.dataset.v; document.querySelectorAll("#histView button").forEach(x=>x.classList.toggle("on",x===b));
  $("histDays").classList.toggle("hidden",histView==="catalog"); refreshHistory(); });
document.querySelectorAll("#histDays button").forEach(b=>b.onclick=()=>{
  histDays=+b.dataset.v; document.querySelectorAll("#histDays button").forEach(x=>x.classList.toggle("on",x===b)); refreshHistory(); });
let histT=0;
$("histSearch").addEventListener("input",e=>{ histQuery=e.target.value.trim(); clearTimeout(histT); histT=setTimeout(refreshHistory,250); });
function renderOverview(){
  const s=lastState; if(!s) return;
  const b=s.bjorn, x=s.security||{}, w=watchBrief;
  const tile=(go,cls,big,label,sub)=>`<a class="tile ${cls}" href="#${go}">
    <b>${big}</b><span class="tl">${label}</span><span class="ts2">${sub}</span></a>`;
  const unknown=x.unknown_hosts||0, risky=x.risky_ports||0;
  const probs=lastProblems?lastProblems.counts:{bad:0,warn:0,info:0};
  $("ovTiles").innerHTML=[
    tile("net", risky?"bad":(unknown?"warn":"good"), s.stats.hosts,
         "устройств в сети", risky?`опасных портов: ${risky}`:(unknown?`без отметки «своё»: ${unknown}`:"все свои")),
    tile("air", x.weak_networks?"warn":"good", s.stats.live_networks,
         "сетей в эфире", x.weak_networks?`открытых/WEP: ${x.weak_networks}`:`всего видели: ${s.stats.networks}`),
    tile("watch", !w||!w.enabled?"warn":(w.bad?"bad":(w.warn?"warn":"good")), w?(w.bad+w.warn):"—",
         "замечаний дозора", !w?"загружаю…":(w.enabled?`${w.ok} проверок в порядке`:"дозор выключен")),
    tile("overview", probs.bad?"bad":(probs.warn?"warn":"good"), probs.bad+probs.warn, "проблем сейчас",
         probs.bad+probs.warn?"список ниже":"тихо"),
    tile("path", "gold", `LVL ${b.level}`, esc(b.rank.split(" — ").pop()),
         b.progress.to_next?`ещё ${b.progress.to_next} XP`:"вершина"),
  ].join("");
  $("ovStamp").textContent=`обновлено ${new Date().toLocaleTimeString()}`;
  const np=probs.bad+probs.warn;
  $("navAlerts").textContent=np||""; $("navAlerts").className="nb "+(probs.bad?"bad":(probs.warn?"warn":""));
  $("navAir").textContent=s.stats.live_networks||"";
  $("navPath").textContent=b.level;
}

// ---- ночной дозор ----
let watchBrief=null, watchHours=12;
const ST_ICON={ok:"✓",warn:"!",bad:"✕",unknown:"?"};
function renderWatchBrief(w){
  watchBrief=w; if(!w) return;
  const n=w.bad+w.warn;
  $("navWatch").textContent=n||""; $("navWatch").className="nb "+(w.bad?"bad":(w.warn?"warn":""));
  $("watchCount").textContent=w.enabled?`${w.ok} в порядке · ${w.warn} ⚠ · ${w.bad} ✕`:"выключен";
  const el=$("watchStamp"); el.classList.toggle("busy",!!w.running);
  el.textContent=w.running?"проверяю…":(w.last?`проверено ${fmtAge(w.last)} назад · каждые ${Math.round(w.interval/60)} мин`:"ещё не проверялось");
  $("watchRun").classList.toggle("busy",!!w.running); $("watchRun").disabled=!!w.running;
  $("watchRun").querySelector(".lbl").textContent=w.running?"":"⟳";
  renderWatchHero(w);
}
function plural(n, one, few, many){
  const m10=n%10, m100=n%100;
  return m10===1&&m100!==11?one:(m10>=2&&m10<=4&&(m100<10||m100>=20)?few:many);
}
function problemText(bad, warn){
  const parts=[];
  if(bad) parts.push(`${bad} ${plural(bad,"сбой","сбоя","сбоев")}`);
  if(warn) parts.push(`${warn} ${plural(warn,"замечание","замечания","замечаний")}`);
  return parts.join(" · ");
}
function renderWatchHero(w){
  const cls=!w.enabled?"off":(w.bad?"bad":(w.warn?"warn":"good"));
  const icon={off:"⏸",bad:"✕",warn:"!",good:"✓"}[cls];
  const head=!w.enabled?"Дозор выключен":(w.bad||w.warn?problemText(w.bad,w.warn):"Всё спокойно");
  const next=w.last&&w.interval?Math.max(0,Math.round((w.last+w.interval-Date.now()/1000)/60)):null;
  const sub=w.running?"проверяю прямо сейчас…":
    !w.enabled?"Включи его в Настройках → Ночной дозор":
    (w.last?`проверено ${fmtAge(w.last)} назад · следующая проверка ${next?`через ${next} мин`:"вот-вот"}`:"ещё не проверялось");
  once("whero",[cls,head,sub,w.ok,w.warn,w.bad,!!w.running],()=>{
    $("watchHero").innerHTML=`
      <div class="wring ${cls}${w.running?" spinning":""}"><span>${icon}</span></div>
      <div class="wsum">
        <div class="wtitle ${cls}">${esc(head)}</div>
        <div class="wsub">${esc(sub)}</div>
        <div class="wchips">
          <span class="wchip good">✓ ${w.ok} в порядке</span>
          <span class="wchip warn ${w.warn?"":"zero"}">! ${w.warn} ${plural(w.warn,"замечание","замечания","замечаний")}</span>
          <span class="wchip bad ${w.bad?"":"zero"}">✕ ${w.bad} ${plural(w.bad,"сбой","сбоя","сбоев")}</span>
        </div>
      </div>
      <button class="primary wnow" ${w.running?"disabled":""}>${w.running?"Проверяю…":"⟳ Проверить сейчас"}</button>`;
    $("watchHero").querySelector(".wnow").onclick=()=>$("watchRun").click();
  });
}
const openGroups=new Set();
async function refreshWatch(){
  let d; try{ d=await jget("/api/watch?hours="+watchHours); }catch(e){ return; }
  const rank=g=>g.bad?0:(g.warn?1:2);
  const groups=[...d.groups].sort((x,y)=>rank(x)-rank(y));
  once("wg",[groups.map(g=>[g.id,g.items.map(i=>[i.status,i.detail,i.since])]),[...openGroups]],()=>{
    $("watchGroups").innerHTML=groups.length?groups.map(g=>{
      const cls=g.bad?"bad":(g.warn?"warn":"good");
      const unknown=g.items.filter(i=>i.status==="unknown").length;
      const open=openGroups.has(g.id) || (!openGroups.has("!"+g.id) && (g.bad||g.warn));
      const shown=g.items.filter(i=>open||(i.status!=="ok"&&i.status!=="unknown"))
        .sort((x,y)=>({bad:0,warn:1,unknown:2,ok:3}[x.status]??2)-({bad:0,warn:1,unknown:2,ok:3}[y.status]??2));
      const items=open?shown.map(i=>`<div class="wi ${esc(i.status)}">
          <span class="wst">${ST_ICON[i.status]||"?"}</span>
          <div class="wbody"><div class="wt">${esc(i.title)}</div><div class="wd">${esc(i.detail)}</div></div>
          ${i.status!=="ok"&&i.status!=="unknown"&&i.since?`<span class="wage">уже ${fmtAge(i.since)}</span>`:""}
        </div>`).join(""):"";
      const state=g.bad||g.warn?problemText(g.bad,g.warn)
        :(g.items.length&&unknown===g.items.length?"нет данных":"всё в порядке");
      const total=g.items.length;
      return `<div class="wg ${cls}${open?" open":""}">
        <button class="wgh" data-g="${esc(g.id)}" data-open="${open?1:0}" aria-expanded="${open}">
          <span class="wgi">${g.icon}</span>
          <span class="wgname">${esc(g.title)}<small>${total} ${plural(total,"проверка","проверки","проверок")}</small></span>
          <span class="wgstate ${cls}${state==="нет данных"?" unk":""}">${esc(state)}</span>
          <i class="chev">▾</i></button>
        ${items?`<div class="wis">${items}</div>`:""}</div>`;
    }).join(""):`<div class="empty">Дозор ещё не сделал первый круг — подожди минуту или нажми «Проверить сейчас».</div>`;
    $("watchGroups").querySelectorAll(".wgh").forEach(b=>b.onclick=()=>{
      const id=b.dataset.g, isOpen=b.dataset.open==="1";
      openGroups.delete(id); openGroups.delete("!"+id);
      openGroups.add(isOpen?"!"+id:id);          // remember the owner's choice, even against auto-open
      refreshWatch(); });
  });
  const all=d.incidents||[], inc=all.filter(i=>!i.open);
  incOpen={}; all.filter(i=>i.open).forEach(i=>incOpen[i.key]=i); renderProblems();
  const openN=all.length-inc.length;
  $("incCount").textContent=all.length?(openN?`${openN} ${plural(openN,"открыта","открыты","открыто")} · закрыто ${inc.length}`:`всё закрыто · ${inc.length}`):"тихо";
  $("incCount").className="pill "+(openN?"bad":"good");
  $("incStamp").textContent=d.state&&d.state.last_end?"последний круг дозора "+clock(d.state.last_end):"";
  once("wl",[inc.map(i=>[i.key,i.open,i.status,i.times,i.episodes.map(e=>[e.opened,e.closed,e.detail])]),[...openInc]],()=>{
    $("watchLog").innerHTML=inc.length?inc.map(i=>{
      const cls=i.open?i.status:"ok";
      const eps=i.episodes.map((e,n)=>{
        const first=n===i.episodes.length-1;
        if(e.note) return `<div class="iep"><span class="iwhen">${clock(e.opened)}</span><span>${esc(e.detail)}</span></div>`;
        const o=e.opened?`<span class="iop">${first?"обнаружена":"открыта снова"} <b>${clock(e.opened)}</b></span>`
                        :`<span class="iop dim">открыта раньше выбранного периода</span>`;
        const c=e.closed?`<span class="icl">закрыта <b>${clock(e.closed)}</b></span>${e.opened?`<span class="idur">длилась ${fmtDur(e.closed-e.opened)}</span>`:""}`
                        :`<span class="istill">не закрыта — уже ${fmtDur(Date.now()/1000-e.opened)}</span>`;
        return `<div class="iep ${e.closed?"closed":"open"}"><i class="idot"></i>${o}<span class="iarr">→</span>${c}</div>`;
      }).join("");
      const det=(i.episodes.find(e=>e.detail&&!e.note)||{}).detail||"";
      const isOpen=openInc.has(i.key);
      return `<div class="inc ${cls}">
        <button class="inch" data-k="${esc(i.key)}" data-open="${isOpen?1:0}">
          <span class="wst">${i.open?ST_ICON[i.status]:"✓"}</span>
          <span class="iname">${esc(i.title)}</span>
          <span class="ibadge ${cls}">${i.open?"открыта":"закрыта"}</span>
          ${i.times>1?`<span class="itimes">${i.times} ${plural(i.times,"раз","раза","раз")} за период</span>`:""}
          <i class="chev">▾</i></button>
        <div class="ieps">${eps}</div>
        ${isOpen&&det?`<div class="wd idet">${esc(det)}</div>`:""}</div>`;
    }).join(""):`<div class="empty">За это время ничего не закрывалось.</div>`;
    $("watchLog").querySelectorAll(".inch").forEach(b=>b.onclick=()=>{
      const k=b.dataset.k, was=b.dataset.open==="1";
      was?openInc.delete(k):openInc.add(k); delete rendered.wl; refreshWatch(); });
  });
}
const openInc=new Set();
function clock(ts){
  const t=new Date(ts*1000), now=new Date();
  const hm=t.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",hour12:false});
  return t.toDateString()===now.toDateString()?hm:t.toLocaleDateString("ru-RU",{day:"numeric",month:"short"})+" "+hm;
}
function fmtDur(s){
  s=Math.max(0,Math.round(s));
  if(s<90) return s+" с"; if(s<5400) return Math.round(s/60)+" мин";
  if(s<172800) return (s/3600).toFixed(1).replace(".0","")+" ч"; return Math.round(s/86400)+" дн";
}
function hb(n){
  if(n==null) return "—"; if(n<1024) return n+" Б";
  const u=["КБ","МБ","ГБ","ТБ"]; let i=-1; do{ n/=1024; i++; }while(n>=1024&&i<3);
  return (n>=100?Math.round(n):n.toFixed(1))+" "+u[i];
}

// ---- сайты, трафик и маршруты по устройствам ----
let trDays=1, trData=null; const trOpen=new Set();
async function refreshTraffic(force){
  if(view!=="net"&&!force) return;
  $("trRun").classList.add("busy");
  if(!trData) $("traffic").innerHTML=`<div class="empty">Читаю роутер: журнал сайтов, счётчик трафика и живые соединения — первый раз до 20 секунд…</div>`;
  try{ trData=await jget("/api/traffic?days="+trDays); }catch(e){ $("trRun").classList.remove("busy"); return; }
  $("trRun").classList.remove("busy");
  renderTraffic();
}
// ---- слежка: оценка «устройство → сервер», программы этого ПК, поиск устройств в сети ----
let spyDays=1, spyData=null, spyLevel="alert", spyQuery=""; const spyOpen=new Set();
const SPY_LV={high:["✕","bad","высокая"],medium:["!","warn","средняя"],low:["·","ok","низкая"]};
async function refreshSpy(force){
  if(view!=="net"&&!force) return;
  $("spyRun").classList.add("busy");
  try{ spyData=await jget("/api/analysis?days="+spyDays); }catch(e){ spyData=null; }
  $("spyRun").classList.remove("busy");
  renderSpy();
  refreshPrograms(); refreshDiscovery();
}
function renderSpy(){
  const d=spyData, box=$("spy");
  if(!d||!d.items){ box.innerHTML=`<div class="empty">Анализ не получен.</div>`; return; }
  const c=d.counts||{};
  $("spyCount").textContent=(c.high||0)+(c.medium||0);
  $("spyStamp").textContent=d.last_look?"последний взгляд "+fmtAge(d.last_look):"";
  $("spySum").innerHTML=d.minutes
    ? `<span class="sv bad">✕ ${c.high||0} высокая</span><span class="sv warn">! ${c.medium||0} средняя</span><span class="sv">· ${c.low||0} низкая</span>`
      +`<span class="dim">устройств ${d.devices} · серверов ${d.hosts} · записано минут ${d.minutes}</span>`
    : "";
  if(!d.minutes){ box.innerHTML=`<div class="empty">Записей пока нет. Bjorn начинает копить их с этого запуска: первые оценки появятся через несколько минут, ритм маячков — через час-два работы.</div>`; return; }
  const q=spyQuery.toLowerCase();
  let items=d.items.filter(i=>(spyLevel==="all"||i.level!=="low")
    &&(!q||i.host.includes(q)||(i.device||"").toLowerCase().includes(q)||(i.company||"").toLowerCase().includes(q)||i.ip.includes(q)));
  if(!items.length){ box.innerHTML=`<div class="empty">${spyLevel==="all"?"Ничего не найдено.":"Подозрительного нет. Нажми «всё», чтобы увидеть полный список."}</div>`; return; }
  box.innerHTML=items.slice(0,150).map(i=>{
    const [ic,cls,lv]=SPY_LV[i.level], key=i.ip+"|"+i.host, open=spyOpen.has(key);
    const tags=[i.period?esc(i.period):"", i.new?"новый для устройства":"", i.stream==="audio"?"поток звука":i.stream==="video"?"поток видео":"",
                i.mark==="ok"?"своё":i.mark==="watch"?"наблюдение":""].filter(Boolean).map(t=>`<span class="tag">${t}</span>`).join("");
    return `<div class="spyrow ${cls}${open?" open":""}" data-k="${esc(key)}">
      <div class="spyhead">
        <span class="score ${cls}" title="Оценка подозрительности: ${lv}">${i.score}</span>
        <span class="who">${i.device_icon||""} ${esc(i.device||i.ip)}</span>
        <span class="arrow">→</span>
        <span class="srv">${esc(i.host)}</span>
        <span class="comp">${esc(i.company||"не опознан")}</span>
        <span class="vol">↑ ${hb(i.up)} · ↓ ${hb(i.down)} · ${i.contacts} обр.</span>
      </div>
      <div class="spytags">${tags}<span class="guess">вероятно: ${esc(i.title)}</span></div>
      ${open?`<div class="spybody">
        <div><b>Что, вероятно, уходит</b> (предположение, уверенность ${esc(i.confidence)}): ${i.data.map(esc).join("; ")}</div>
        <div><b>Почему такая оценка:</b><ul>${i.why.map(w=>`<li>${esc(w)}</li>`).join("")}</ul></div>
        <div class="dim">адрес устройства ${esc(i.ip)} · впервые ${new Date(i.first*1000).toLocaleString("ru")} · последний раз ${new Date(i.last*1000).toLocaleString("ru")}</div>
        <div class="spyact">
          <button class="mini" data-mark="ok" data-h="${esc(i.host)}">это своё</button>
          <button class="mini" data-mark="watch" data-h="${esc(i.host)}">наблюдать</button>
          ${i.mark?`<button class="mini" data-mark="" data-h="${esc(i.host)}">снять метку</button>`:""}
        </div></div>`:""}
    </div>`; }).join("")+(items.length>150?`<div class="dim">показаны первые 150 из ${items.length}</div>`:"");
}
$("spy").addEventListener("click",async e=>{
  const m=e.target.closest("[data-mark]");
  if(m){ await jpost("/api/analysis/mark",{host:m.dataset.h,mark:m.dataset.mark}); refreshSpy(true); return; }
  if(e.target.closest(".spybody")) return;          // details are for reading and copying: a click there does not close the row
  const r=e.target.closest(".spyrow"); if(!r) return;
  const k=r.dataset.k; spyOpen.has(k)?spyOpen.delete(k):spyOpen.add(k); renderSpy();
});
$("spyRun").onclick=()=>refreshSpy(true);
$("spySpan").addEventListener("click",e=>{ const b=e.target.closest("button"); if(!b) return;
  spyDays=+b.dataset.v; document.querySelectorAll("#spySpan button").forEach(x=>x.classList.toggle("on",x===b)); refreshSpy(true); });
$("spyLevel").addEventListener("click",e=>{ const b=e.target.closest("button"); if(!b) return;
  spyLevel=b.dataset.v; document.querySelectorAll("#spyLevel button").forEach(x=>x.classList.toggle("on",x===b)); renderSpy(); });
$("spyFilter").addEventListener("input",e=>{ spyQuery=e.target.value.trim(); renderSpy(); });
setInterval(()=>refreshSpy(false),60000);

async function refreshPrograms(){
  let d; try{ d=await jget("/api/pc/programs"); }catch(e){ return; }
  $("pcCount").textContent=d.ok?d.programs:"—";
  if(!d.ok){ $("pcProgs").innerHTML=`<div class="empty">${esc(d.error||"не прочитано")}</div>`; return; }
  if(!d.items.length){ $("pcProgs").innerHTML=`<div class="empty">Открытых соединений наружу сейчас нет.</div>`; return; }
  $("pcProgs").innerHTML=`<table><thead><tr><th>Программа</th><th>Сервер</th><th>Чей</th><th>Вероятно</th><th>Порты</th></tr></thead><tbody>`
    +d.items.map(i=>`<tr class="${i.risk>=3?"bad":i.risk===2?"warn":""}"><td title="${esc(i.path||"")}">${esc(i.process)}</td>
      <td>${esc(i.host||i.remote)}${i.named?"":` <span class="tag">без имени</span>`}${i.via_proxy?` <span class="tag">через прокси роутера</span>`:""}</td><td>${esc(i.company||"—")}</td>
      <td>${esc(i.title)}</td><td>${i.ports.join(", ")}${i.odd_ports.length?` <span class="tag">необычный порт</span>`:""}</td></tr>`).join("")
    +`</tbody></table>`;
}
async function refreshDiscovery(){
  let d; try{ d=await jget("/api/lan/discovery"); }catch(e){ return; }
  const seekers=d.devices.filter(x=>x.seeker&&!x.self);
  $("discCount").textContent=seekers.length;
  const err=Object.entries(d.errors||{}).map(([k,v])=>`${k}: ${v}`).join("; ");
  if(!d.devices.length){
    $("disc").innerHTML=`<div class="empty">${d.listening?"Пока тихо: объявлений не слышно. Слушаю с момента запуска.":"Слушать не получилось"+(err?" — "+esc(err):"")+". Проверь, что брандмауэр Windows разрешает Python входящие в частной сети."}</div>`; return; }
  $("disc").innerHTML=(err?`<div class="dim">часть каналов не слушается: ${esc(err)}</div>`:"")
    +`<table><thead><tr><th>Устройство</th><th>Что ищет</th><th>Чем объявляет себя</th><th>Последний раз</th></tr></thead><tbody>`
    +d.devices.map(x=>`<tr class="${x.wide&&!x.self?"warn":""}"><td>${esc(x.name||x.ip)}${x.self?` <span class="tag">этот компьютер</span>`:""}<div class="dim">${esc(x.ip)}</div></td>
      <td>${x.searches.map(s=>`${esc(s.what)} <span class="dim">×${s.n}</span>`).join("<br>")||"—"}</td>
      <td>${x.announces.map(s=>`${esc(s.what)} <span class="dim">×${s.n}</span>`).join("<br>")||"—"}</td>
      <td>${fmtAge(x.last)}</td></tr>`).join("")+`</tbody></table>`;
}

// ---- сортировка по клику на заголовок: {col, dir}; повторный клик меняет направление ----
const sorts={trt:{col:"bytes",dir:-1}, trd:{col:"traffic",dir:-1}, trs:{col:"traffic",dir:-1}, rts:{col:"traffic",dir:-1}};
function sortBy(list,key,cols){
  const st=sorts[key], f=cols[st.col]; if(!f) return list;
  return [...list].sort((a,b)=>{ const x=f(a), y=f(b);
    const r=typeof x==="string"||typeof y==="string"?String(x??"").localeCompare(String(y??""),"ru",{numeric:true}):(x??-1)-(y??-1);
    return r*st.dir; });
}
function sh(key,col,label,cls){
  const st=sorts[key], on=st.col===col;
  return `<button class="sorth ${cls||""} ${on?"on":""}" data-sk="${key}" data-sc="${col}" title="Сортировать">${label}${on?(st.dir<0?" ▼":" ▲"):""}</button>`;
}
document.addEventListener("click",e=>{
  const b=e.target.closest(".sorth"); if(!b) return;
  e.stopPropagation(); e.preventDefault();
  const st=sorts[b.dataset.sk], col=b.dataset.sc;
  if(st.col===col) st.dir=-st.dir; else { st.col=col; st.dir=["name","host","route","node","delay"].includes(col)?1:-1; }
  ({trt:renderTraffic,trd:renderTraffic,trs:renderTraffic,rts:renderRoutes})[b.dataset.sk]();
},true);
const TRD={name:v=>(v.name||"~"+v.ip).toLowerCase(), traffic:v=>v.proxy_down+v.proxy_up+v.direct_down+v.direct_up,
  proxy:v=>v.proxy_down+v.proxy_up, direct:v=>v.direct_known?v.direct_down+v.direct_up:-1, sites:v=>v.site_count, visits:v=>v.visits};
const TRS={host:x=>x.host, visits:x=>x.visits||0, last:x=>x.last||"", traffic:x=>(x.proxy_down||0)+(x.proxy_up||0)+(x.direct_down||0)+(x.direct_up||0),
  proxy:x=>(x.proxy_down||0)+(x.proxy_up||0), direct:x=>(x.direct_down||0)+(x.direct_up||0), route:x=>(x.routes[0]||{}).route||"~"};
const RTS={name:x=>x.name.toLowerCase(), traffic:x=>x.up+x.down, node:x=>x.live?(x.live.node||x.live.now||""):"~",
  delay:x=>x.live?(x.live.delay||99999):-1, alive:x=>x.live?x.live.alive/Math.max(1,x.live.total):-1};

function pd(dn,up){ return `↓ ${hb(dn)} · ↑ ${hb(up)}`; }
function renderTraffic(){
  const d=trData; if(!d) return;
  const q=$("trFilter").value.trim().toLowerCase();
  const span={0:"за всё время учёта роутера",1:"за сутки",7:"за неделю",30:"за месяц"}[trDays]||"за сутки";
  $("trCount").textContent=d.devices.length+" "+plural(d.devices.length,"устройство","устройства","устройств");
  $("trStamp").textContent=d.mode==="all"?"накопленные счётчики роутера":(d.counting_since?"учёт Bjorn с "+clock(d.counting_since):"");
  const n=d.net||{};
  $("trNet").innerHTML=`<span>вся сеть ${span}:</span><b class="px">через прокси ${pd(n.proxy_down,n.proxy_up)}</b><b class="dr">напрямую ${pd(n.direct_down,n.direct_up)}</b>`;
  $("trNotes").innerHTML=[...d.notes,d.poll_error?"живые соединения не прочитаны: "+d.poll_error:null,
    d.nlbw_bad?"счётчик устройств на роутере (nlbwmon) сбоит: показал больше, чем прошло через интернет-порт, — такие отрезки в «напрямую» не засчитаны.":null].filter(Boolean)
    .map(x=>`<div class="note inl">⚠ ${esc(x)}</div>`).join("");
  $("trTop").innerHTML=`<div class="trr trtop trhd">${sh("trt","host","сайт")}${sh("trt","bytes","трафик")}${sh("trt","visits","заходов")}${sh("trt","devices","устройств")}</div>`+
    sortBy(d.top||[],"trt",{host:x=>x.host,bytes:x=>x.bytes,visits:x=>x.visits,devices:x=>x.devices}).map(x=>
      `<div class="trr trtop"><span class="trhost">${esc(x.host)}</span><span>${x.bytes?hb(x.bytes):"—"}</span><span>${x.visits||"—"}</span><span>${x.devices}</span></div>`).join("");
  const via=r=>`<span class="rchip ${r.route.startsWith("напрямую")?"direct":""}">${esc(r.route)}</span>`;
  const devs=sortBy(d.devices,"trd",TRD);
  $("traffic").innerHTML=(d.devices.length?`<div class="trh trhead">${sh("trd","name","устройство")}${sh("trd","proxy","через прокси")}${sh("trd","direct","напрямую")}${sh("trd","sites","сайтов / заходов")}<i></i></div>`:"")+devs.map(v=>{
    const nameHit=!q||(v.name||"").toLowerCase().includes(q)||v.ip.includes(q);
    const sites=sortBy(v.sites.filter(x=>nameHit||x.host.includes(q)),"trs",TRS);
    if(q&&!nameHit&&!sites.length) return "";
    const open=trOpen.has(v.ip)||(q&&!nameHit);
    const body=open?`<div class="trb">
      ${v.routes.length?`<div class="trroutes"><span class="dim">маршруты ${span}:</span>${v.routes.map(r=>`<span class="rchip ${r.route.startsWith("напрямую")?"direct":""}">${esc(r.route)}</span>`).join("")}</div>`:""}
      <div class="trtable"><div class="trr trhd">${sh("trs","host","сайт / адрес")}${sh("trs","visits","заходов")}${sh("trs","last","последний")}${sh("trs","proxy","через прокси")}${sh("trs","direct","напрямую")}${sh("trs","route","маршрут")}</div>
      ${sites.map(x=>`<div class="trr"><span class="trhost">${esc(x.host)}${(x.paths||[]).map(pth=>`<small class="trpath">${esc(pth)}</small>`).join("")}</span>
        <span>${x.visits||"—"}</span><span>${x.last?esc(x.last.slice(5,16)):"—"}</span>
        <span>${x.proxy_down||x.proxy_up?pd(x.proxy_down,x.proxy_up):"—"}</span>
        <span>${x.direct_down||x.direct_up?pd(x.direct_down,x.direct_up):"—"}</span>
        <span class="trvia">${x.routes.length?x.routes.map(via).join(""):`<i class="dim">—</i>`}</span></div>`).join("")}
      ${v.site_count>v.sites.length?`<div class="dim trnone">…и ещё ${v.site_count-v.sites.length} — сузь поиском</div>`:""}</div></div>`:"";
    return `<div class="trd ${open?"open":""}">
      <button class="trh" data-ip="${esc(v.ip)}">
        <span class="trname">${esc(v.name||"без имени")}<small>${esc(v.ip)}</small></span>
        <span class="trnum px"><small>через прокси ${span}</small>${pd(v.proxy_down,v.proxy_up)}</span>
        <span class="trnum dr"><small>напрямую ${span}</small>${v.direct_known?pd(v.direct_down,v.direct_up):"нет данных"}</span>
        <span class="trnum"><small>сайтов / заходов</small>${v.site_count} / ${v.visits}</span>
        <i class="chev">▾</i></button>${body}</div>`;
  }).join("")||`<div class="empty">${q?"Ничего не найдено.":"Данных пока нет: включи чтение роутера в настройках."}</div>`;
  $("traffic").querySelectorAll(".trh").forEach(b=>b.onclick=()=>{ const ip=b.dataset.ip; trOpen.has(ip)?trOpen.delete(ip):trOpen.add(ip); renderTraffic(); });
}
$("trRun").onclick=()=>refreshTraffic(true);
$("trFilter").oninput=renderTraffic;
document.querySelectorAll("#trSpan button").forEach(b=>b.onclick=()=>{
  trDays=+b.dataset.v; document.querySelectorAll("#trSpan button").forEach(x=>x.classList.toggle("on",x===b)); refreshTraffic(true); });
setInterval(()=>refreshTraffic(false),60000);

// ---- размер текста: на 2K без масштаба мелко ----
(function zoomer(){
  const steps=[0.9,1,1.15,1.3,1.45,1.6,1.8,2];
  const auto=()=>{ const w=screen.width*(window.devicePixelRatio>1.4?0.75:1); return w>=3200?1.8:w>=2400?1.45:w>=1900?1.3:w>=1600?1.15:1; };
  let z; try{ z=parseFloat(localStorage.getItem("bjorn.zoom")); }catch(e){}
  if(!steps.includes(z)) z=auto();
  const apply=()=>{ document.documentElement.style.zoom=z; $("zoomVal").textContent=Math.round(z*100)+"%";
    document.documentElement.style.setProperty("--head", $("top").offsetHeight+"px"); };
  const move=d=>{ const i=Math.min(steps.length-1,Math.max(0,steps.indexOf(z)+d)); z=steps[i]; try{ localStorage.setItem("bjorn.zoom",z); }catch(e){} apply(); };
  $("zoomIn").onclick=()=>move(1); $("zoomOut").onclick=()=>move(-1);
  apply();
})();

$("watchRun").onclick=async()=>{
  $("watchRun").classList.add("busy"); $("watchRun").disabled=true; $("watchStamp").textContent="проверяю…";
  try{ const r=await jpost("/api/watch/run",{}); toast(r.already?"Дозор уже идёт":`Дозор: круг пройден, перемен ${r.events}`,"info"); }
  catch(e){ toast("Сервер не ответил","err"); }
  await Promise.all([refreshWatch(),refreshState(),refreshEvents()]);
};
document.querySelectorAll("#watchSpan button").forEach(b=>b.onclick=()=>{
  watchHours=+b.dataset.v; delete rendered.wl;
  document.querySelectorAll("#watchSpan button").forEach(x=>x.classList.toggle("on",x===b));
  $("watchText").classList.add("hidden"); refreshWatch();
});
$("watchSummary").onclick=async()=>{
  const el=$("watchText");
  if(!el.classList.contains("hidden")&&el.dataset.kind!=="journal"){ el.classList.add("hidden"); return; }
  const d=await jget("/api/watch/summary?hours="+watchHours); el.dataset.kind="summary"; el.textContent=d.text; el.classList.remove("hidden");
};
$("watchJournal").onclick=async()=>{
  const el=$("watchText");
  if(!el.classList.contains("hidden")&&el.dataset.kind==="journal"){ el.classList.add("hidden"); return; }
  const d=await jget("/api/journal?lines=300");
  el.dataset.kind="journal";
  el.textContent="Файл на этом компьютере: "+d.file+"\n\n"+(d.lines.length?d.lines.join("\n"):"Пока пусто — первая запись появится после круга дозора.");
  el.classList.remove("hidden"); el.scrollTop=el.scrollHeight;
};
$("watchSend").onclick=async()=>{
  const r=await jpost("/api/watch/summary/send",{hours:watchHours});
  toast(r.error?"Не отправилось: "+r.error:"Сводка ушла в Telegram", r.error?"err":"info");
};

// ---- защита роутера: отчёт zb-lansec ----
function busy(btn,on){ btn.classList.toggle("busy",on); btn.disabled=on; btn.querySelector(".lbl").textContent=on?"":"⟳"; }
const guardOpen=new Set();
let lastGuard=null;
async function refreshGuard(fresh){
  const b=$("guardRun"); if(fresh) busy(b,true);
  let d; try{ d=await jget("/api/router/report"+(fresh?"?fresh=1":"")); }catch(e){ d={ok:false,error:"сервер не ответил"}; }
  busy(b,false);
  lastGuard=d; renderGuard();
}
function guardGroups(d){
  // zb-lansec sections and zb-beacons sections → one list of groups: {id, icon, title, warn, kind, rows}
  const groups=d.sections.map((s,i)=>({id:"s"+i, icon:s.icon, title:s.title, kind:s.title.startsWith("Устройства")?"devices":"lines",
    warn:s.lines.filter(l=>l.level==="warn").length, rows:s.lines}));
  (d.beacons?d.beacons.sections:[]).forEach((s,i)=>{
    const alarm="🎯🆕".includes(s.icon)&&s.items.length;
    groups.push({id:"b"+i, icon:s.icon, title:"Маячки · "+s.title.replace(/\s+—\s+\d+.*$/,""), kind:"beacons",
      count:s.items.length, warn:alarm?s.items.length:0,
      rows:s.items.map(t=>({level:alarm?"warn":"info", text:t}))});
  });
  return groups;
}
function renderGuard(){
  const d=lastGuard; if(!d) return;
  const hero=$("guardHero");
  if(!d.ok){
    $("guardCount").textContent="—"; $("guardStamp").textContent=""; hero.classList.add("hidden"); $("guardFix").innerHTML="";
    $("guard").innerHTML=`<div class="empty">${esc(d.error||"нет данных")}<br><a href="#secSettings" class="export">Настройки → Защита роутера</a></div>`; return;
  }
  const groups=guardGroups(d);
  const fixes=[];
  groups.forEach(g=>{ if(g.kind==="beacons") return;
    g.rows.forEach((l,i)=>{ if(l.level!=="warn") return;
      let text=l.text, more="";
      if(/:\s*$/.test(text)){              // «2 направлений:» — the details are the next lines
        const tail=[]; for(let j=i+1;j<g.rows.length&&g.rows[j].level!=="warn"&&g.rows[j].level!=="ok";j++) tail.push(g.rows[j].text);
        const n=parseInt(text,10);
        text=isNaN(n)?text.replace(/:\s*$/,"")
          :`${g.title.replace(/\s*\(сейчас\)/,"")}: ${n} ${plural(n,"направление","направления","направлений")}`;
        more=tail.join(" · ");
      }
      fixes.push({g, text, more});
    }); });
  groups.filter(g=>g.kind==="beacons"&&g.warn).forEach(g=>fixes.push({g, text:`${g.warn} ${plural(g.warn,"маячок","маячка","маячков")}: ${g.rows[0].text.split(" — ")[0]}${g.warn>1?" и др.":""}`}));
  const n=fixes.length, cls=n?"warn":"good";
  $("guardCount").textContent=n?`${n} ${plural(n,"замечание","замечания","замечаний")}`:"всё спокойно";
  $("guardCount").className="pill "+cls;
  $("guardStamp").textContent=`отчёт ${fmtAge(d.ts)} назад`;
  hero.classList.remove("hidden");
  hero.innerHTML=`<div class="wring ${cls}"><span>${n?"!":"✓"}</span></div>
    <div class="wsum"><div class="wtitle ${cls}">${n?`${n} ${plural(n,"замечание","замечания","замечаний")}`:"Роутер в порядке"}</div>
      <div class="wsub">${esc(d.stamp||"")}</div>
      <div class="wchips">${groups.filter(g=>g.kind!=="beacons").map(g=>`<span class="wchip ${g.warn?"warn":"good"}">${g.icon} ${esc(g.title.replace(/ за 24 ч| \(сейчас\)/,""))}</span>`).join("")}</div></div>
    <button class="primary wnow" id="guardNow">⟳ Обновить отчёт</button>`;
  $("guardNow").onclick=()=>refreshGuard(true);
  $("guardFix").innerHTML=n?`<h3 class="subh2">Что поправить</h3>`+fixes.map(f=>`<div class="fix">
      <span class="wst">!</span><div class="wbody"><div class="wt">${esc(f.text)}</div>${f.more?`<div class="wd fmore">${esc(f.more)}</div>`:""}<div class="wd">${f.g.icon} ${esc(f.g.title)}</div></div></div>`).join(""):"";
  once("guardList",[groups.map(g=>[g.id,g.warn,g.rows.map(r=>r.text)]),[...guardOpen]],()=>{
    $("guard").innerHTML=groups.map(g=>{
      const open=guardOpen.has(g.id)||(!guardOpen.has("!"+g.id)&&g.warn>0);
      const state=g.warn?`${g.warn} ${plural(g.warn,"замечание","замечания","замечаний")}`:
        g.kind==="devices"?`${g.rows.filter(r=>r.text.includes(" · ")).length} в сети`:
        g.kind==="beacons"?(g.count?`${g.count}`:"чисто"):"всё в порядке";
      let body="";
      if(open){
        if(g.kind==="devices"){
          body=`<div class="gdev">${g.rows.filter(r=>r.text.includes(" · ")).map(r=>{ const [nm,ip]=r.text.split(" · ");
            return `<div class="dev"><b>${esc(nm)}</b><span>${esc(ip||"")}</span></div>`; }).join("")}</div>`;
        } else if(g.kind==="beacons"){
          const det=(d.beacons&&d.beacons.details)||{};
          body=g.rows.map(r=>{ const parts=r.text.split(" · "); const dom=r.text.split(" — ")[0].trim();
            const full=det[dom]?det[dom].split("\n").slice(1).map(x=>x.trim()).join("\n"):parts.slice(1).join(" · ");
            return `<div class="wi ${r.level==="warn"?"warn":"info"}"><span class="wst">${r.level==="warn"?"!":"·"}</span>
              <div class="wbody"><div class="wt">${esc(parts[0])}</div><div class="wd">${esc(full)}</div></div></div>`; }).join("")
            ||`<div class="wi ok"><span class="wst">✓</span><div class="wbody"><div class="wt">ничего нет</div></div></div>`;
        } else {
          body=g.rows.map(r=>`<div class="wi ${r.level==="ok"?"ok":(r.level==="warn"?"warn":"info")} ${r.level==="detail"?"sub":""}">
            <span class="wst">${{ok:"✓",warn:"!",info:"·",detail:"·"}[r.level]||"·"}</span>
            <div class="wbody"><div class="wt">${esc(r.text)}</div></div></div>`).join("");
        }
      }
      const tone=g.warn?"warn":((g.kind==="beacons"&&g.count)||g.kind==="devices"?"neutral":"good");
      return `<div class="wg ${tone}${open?" open":""}">
        <button class="wgh" data-g="${g.id}" data-open="${open?1:0}" aria-expanded="${open}">
          <span class="wgi">${g.icon}</span>
          <span class="wgname">${esc(g.title)}<small>${g.rows.length} ${plural(g.rows.length,"строка","строки","строк")} отчёта</small></span>
          <span class="wgstate ${tone==="neutral"?"unk":tone}">${esc(state)}</span><i class="chev">▾</i></button>
        ${body?`<div class="wis">${body}</div>`:""}</div>`;
    }).join("");
    $("guard").querySelectorAll(".wgh").forEach(b=>b.onclick=()=>{
      const id=b.dataset.g; guardOpen.delete(id); guardOpen.delete("!"+id);
      guardOpen.add(b.dataset.open==="1"?"!"+id:id); renderGuard(); });
  });
}
$("guardRun").onclick=()=>refreshGuard(true);

// ---- настройки ----
let cfg=null;
async function loadSettings(){
  const d=await jget("/api/settings"); cfg=d.settings;
  $("tgOn").checked=cfg.tg.enabled; $("tgChat").value=cfg.tg.chat_id||"";
  $("tgToken").value=""; $("tgToken").placeholder=cfg.tg.token_set?"задан — оставь пустым, чтобы не менять":"не задан";
  $("tgClear").classList.toggle("hidden",!cfg.tg.token_set);
  $("rtOn").checked=cfg.router.enabled; $("rtHost").value=cfg.router.host||""; $("rtUser").value=cfg.router.user||"";
  if(!d.ssh) $("rtMsg").textContent="На этом ПК не найден ssh — нужен клиент OpenSSH.";
  document.querySelectorAll("[data-rule]").forEach(c=>c.checked=!!cfg.rules[c.dataset.rule]);
  $("wOn").checked=cfg.watch.enabled; $("wAwake").checked=cfg.watch.awake;
  $("wInt").value=Math.round(cfg.watch.interval/60); $("wHour").value=cfg.watch.summary_hour; $("wIgnore").value=cfg.watch.ignore||"";
  renderRouters(d.routers);
}
function renderRouters(list){
  $("routers").innerHTML=list.length?list.map(r=>`<div class="rbox ${r.current?"cur":""}" data-id="${esc(r.net_id)}">
    <div class="rhead"><b>${esc(r.label||(r.current?"Этот роутер":"Роутер"))}</b>
      ${r.current?`<span class="tag on">● сейчас</span>`:""}<span class="mac">${esc(r.gateway?r.gateway+" · ":"")}${esc(r.net_id.replace(/^gw:|^net:/,""))} · устройств ${r.devices}</span></div>
    <label>Название <input data-f="label" value="${esc(r.label)}" placeholder="напр. Дом, Дача" autocomplete="off"></label>
    <label>Имя Wi‑Fi сети <input data-f="ssid" value="${esc(r.ssid)}" placeholder="напр. Home_5G, Home_2G" autocomplete="off"></label>
    ${r.connected_ssid?`<div class="setmsg good">Этот компьютер подключён к «${esc(r.connected_ssid)}» — за ней дозор следит и без записи. Сюда впиши остальные свои сети (через запятую).</div>`:""}
    <label>Пароль Wi‑Fi <span class="pwrow"><input data-f="password" type="password" autocomplete="new-password" placeholder="${r.password_set?"сохранён — оставь пустым, чтобы не менять":"не сохранён"}">
      <button type="button" data-a="show" title="Показать сохранённый пароль" ${r.password_set?"":"disabled"}>показать</button>
      <button type="button" data-a="copy" title="Скопировать пароль" ${r.password_set?"":"disabled"}>копировать</button></span></label>
    <div class="setrow"><button data-a="save" class="primary">Сохранить</button>
      ${r.password_set?`<button data-a="clear" class="ghost">Стереть пароль</button>`:""}
      ${r.current?"":`<button data-a="forget" class="ghost">Забыть запись</button>`}</div>
    <div class="setmsg"></div></div>`).join("")
    :`<div class="empty">Роутер появится здесь, когда ПК подключится к домашней сети.</div>`;
  $("routers").querySelectorAll("button[data-a]").forEach(b=>b.onclick=()=>routerAct(b));
}
async function routerAct(b){
  const box=b.closest(".rbox"), id=box.dataset.id, f=n=>box.querySelector(`[data-f="${n}"]`), msg=box.querySelector(".setmsg");
  const a=b.dataset.a;
  if(a==="save"){
    const r=await jpost("/api/router-meta",{net_id:id,label:f("label").value,ssid:f("ssid").value,password:f("password").value});
    if(r.error){ toast(r.error,"err"); return; }
    toast("Сохранено","info"); renderRouters(r.routers);
    if(r.issue){ const m=document.querySelector(`.rbox[data-id="${CSS.escape(id)}"] .setmsg`); if(m){ m.textContent="⚠ Пароль слабый: "+r.issue; m.className="setmsg warn"; } }
    refreshState();
  } else if(a==="show"||a==="copy"){
    const inp=f("password");
    if(a==="show" && inp.type==="text"){ inp.type="password"; inp.value=""; b.textContent="показать"; return; }
    const r=await jpost("/api/router-meta/reveal",{net_id:id});
    if(r.error){ toast(r.error,"err"); return; }
    if(a==="show"){ inp.type="text"; inp.value=r.password; b.textContent="скрыть"; }
    else { try{ await navigator.clipboard.writeText(r.password); toast("Пароль Wi‑Fi скопирован","info"); }catch(e){ toast("Буфер обмена недоступен — нажми «показать»","err"); } }
  } else if(a==="clear"){
    if(!confirm(tr("Стереть сохранённый пароль Wi‑Fi?"))) return;
    const r=await jpost("/api/router-meta",{net_id:id,password_clear:true}); renderRouters(r.routers);
  } else if(a==="forget"){
    if(!confirm(tr("Забыть запись об этом роутере (название, имя сети, пароль)? Устройства останутся."))) return;
    const r=await jpost("/api/router-meta/forget",{net_id:id}); renderRouters(r.routers);
  }
}
async function saveSettings(patch,okMsg){
  const r=await jpost("/api/settings",patch);
  if(r.error){ toast(r.error,"err"); return false; }
  toast(okMsg||"Сохранено","info"); await loadSettings(); return true;
}
// ---- отчёты роутера ----
async function loadBots(){
  let d; try{ d=await jget("/api/bots"); }catch(e){ return; }
  $("botRouter").innerHTML=d.router.map(c=>`<div class="bot">
      <div class="botn"><code>/${esc(c.cmd)}</code> <b>${esc(c.label)}</b><small>${esc(c.about)}</small></div>
      <div class="bota">${c.view?`<button data-show="${esc(c.cmd)}">показать</button>`:""}${c.send?`<button class="ghost" data-send="${esc(c.cmd)}">в Telegram</button>`:""}</div></div>`).join("");
  $("botRouter").querySelectorAll("[data-show]").forEach(b=>b.onclick=async()=>{
    const el=$("botText"), name=b.dataset.show;
    if(!el.classList.contains("hidden")&&el.dataset.name===name){ el.classList.add("hidden"); return; }
    b.disabled=true; el.dataset.name=name; el.textContent="Спрашиваю роутер…"; el.classList.remove("hidden");
    try{ const r=await jpost("/api/router/view",{name}); el.textContent=r.error?"Не получилось: "+r.error:"$ "+r.cmd+"\n\n"+r.text; }
    catch(e){ el.textContent="Сервер не ответил"; }
    b.disabled=false;
  });
  $("botRouter").querySelectorAll("[data-send]").forEach(b=>b.onclick=async()=>{
    b.disabled=true;
    try{ const r=await jpost("/api/router/tg-report",{name:b.dataset.send});
      toast(r.error?"Роутер: "+r.error:"Роутер собирает отчёт и пришлёт его в Telegram", r.error?"err":"info"); }
    catch(e){ toast("Сервер не ответил","err"); }
    setTimeout(()=>{ b.disabled=false; },5000);
  });
}
loadBots();

// ---- маршруты: трафик по секциям ----
let rtsData=null, rtsLive=null; const rtsOpen=new Set();
async function refreshRoutes(force){
  if(view!=="router"&&!force) return;
  $("rtsRun").classList.add("busy");
  if(!rtsData) $("routes").innerHTML=`<div class="empty">Читаю учёт трафика роутера…</div>`;
  const q=force?"?fresh=1":"";
  try{ [rtsData,rtsLive]=await Promise.all([jget("/api/router/sections"+q),jget("/api/router/routing"+q)]); }catch(e){ $("rtsRun").classList.remove("busy"); return; }
  $("rtsRun").classList.remove("busy");
  renderRoutes();
}
function renderRoutes(){
  const d=rtsData||{ok:false}, live={};
  ((rtsLive&&rtsLive.sections)||[]).filter(x=>x.total).forEach(x=>live[x.name]=x);
  const rows={};
  (d.ok?d.sections:[]).forEach(x=>rows[x.name]={...x});
  Object.values(live).forEach(x=>{ rows[x.name]=rows[x.name]||{name:x.name,up:0,down:0,nodes:[],hosts:[],host_count:0}; rows[x.name].live=x; });
  const list=Object.values(rows), dead=((rtsLive&&rtsLive.dead)||[]).length;
  $("navRouting").textContent=dead||""; $("navRouting").className="nb "+(dead?"warn":"");
  if(!list.length){ $("routes").innerHTML=`<div class="empty">${esc(d.error||"нет данных — включи чтение роутера в настройках")}</div>`; $("rtsCount").textContent="—"; $("rtsTotal").innerHTML=""; return; }
  const on=list.filter(x=>x.live).length;
  $("rtsCount").textContent=`${on} в маршрутизации`+(list.length>on?` · ещё ${list.length-on} только в учёте`:"");
  $("rtsStamp").textContent=d.updated?"учёт роутера: "+String(d.updated).replace("T"," ").replace(/:\d\d(\.\d+)?Z?$/,""):"";
  $("rtsTotal").innerHTML=d.ok?`<span>с ${esc(String(d.since||"").slice(0,10))} через прокси всего:</span><b>↓ ${hb(d.down)} · ↑ ${hb(d.up)}</b>`:"";
  const max=Math.max(1,...list.map(x=>x.up+x.down));
  const dl=ms=>ms?`<span class="${ms<200?"good":ms<600?"warn":"bad"}">${ms} мс</span>`:`<span class="bad">нет ответа</span>`;
  $("routes").innerHTML=`<div class="trh rth trhead">${sh("rts","name","секция")}${sh("rts","node","сейчас через")}${sh("rts","delay","задержка")}${sh("rts","alive","живых путей")}${sh("rts","traffic","трафик за месяц")}<i></i></div>`+sortBy(list,"rts",RTS).sort((x,y)=>(!!y.live)-(!!x.live)).map(x=>{      // what is in the routing now — first
    const open=rtsOpen.has(x.name), L=x.live;
    return `<div class="trd ${open?"open":""} ${L&&L.alive===0?"bad":""} ${L?"":"off"}">
      <button class="trh rth" data-s="${esc(x.name)}">
        <span class="trname">${esc(x.name)}</span>
        <span class="trnum">${L?`<b>${esc(L.now)}</b>`:`<small>не в маршрутизации</small>`}</span>
        <span class="trnum">${L?dl(L.delay):"—"}</span>
        <span class="trnum">${L?`${L.alive}/${L.total}`:"—"}</span>
        <span class="rtcell"><span class="rtbar"><i style="width:${x.up+x.down?Math.max(1,Math.round(100*(x.up+x.down)/max)):0}%"></i></span><small>↓ ${hb(x.down)} · ↑ ${hb(x.up)}</small></span>
        <i class="chev">▾</i></button>
      ${open?`<div class="trb rtb">
        <div><h4 class="subh2">Узлы за месяц</h4>${x.nodes.map(n=>`<div class="rtl"><span>${esc(n.name)}</span><b>${hb(n.bytes)}</b></div>`).join("")||`<div class="dim">нет данных</div>`}</div>
        <div><h4 class="subh2">Сайты за месяц</h4>${x.hosts.map(h=>`<div class="rtl"><span>${esc(h.host)}</span><b>${hb(h.bytes)}</b></div>`).join("")||`<div class="dim">нет данных</div>`}
          ${x.host_count>x.hosts.length?`<div class="dim">…и ещё ${x.host_count-x.hosts.length}</div>`:""}</div></div>`:""}</div>`;
  }).join("");
  $("routes").querySelectorAll("button.rth").forEach(b=>b.onclick=()=>{ const k=b.dataset.s; rtsOpen.has(k)?rtsOpen.delete(k):rtsOpen.add(k); renderRoutes(); });
}
$("rtsRun").onclick=()=>refreshRoutes(true);
setInterval(()=>refreshRoutes(false),300000);

$("tgSave").onclick=()=>saveSettings({tg:{enabled:$("tgOn").checked,chat_id:$("tgChat").value,token:$("tgToken").value}});
$("tgClear").onclick=()=>{ if(confirm(tr("Стереть токен бота?"))) saveSettings({tg:{token_clear:true,enabled:false}},"Токен стёрт"); };
$("tgTest").onclick=async()=>{
  await jpost("/api/settings",{tg:{chat_id:$("tgChat").value,token:$("tgToken").value}}); await loadSettings();
  const r=await jpost("/api/tg/test",{});
  if(r.error){ toast("Telegram: "+r.error,"err"); return; }
  // a test that reached the chat means the owner wants the alerts: switch them on rather than leave a silent trap
  if(!$("tgOn").checked){ await jpost("/api/settings",{tg:{enabled:true}}); await loadSettings(); toast("Сообщение отправлено — уведомления включены","info"); }
  else toast("Сообщение отправлено — проверь чат","info");
};
$("rtSave").onclick=async()=>{ if(await saveSettings({router:{enabled:$("rtOn").checked,host:$("rtHost").value,user:$("rtUser").value}})){ refreshGuard(true); refreshRoutes(true); } };
$("rtTest").onclick=async()=>{
  const m=$("rtMsg"); m.className="setmsg"; m.textContent="Спрашиваю роутер…";
  await jpost("/api/settings",{router:{enabled:true,host:$("rtHost").value,user:$("rtUser").value}}); await loadSettings();
  const d=await jget("/api/router/routing?fresh=1");
  m.className="setmsg "+(d.ok?"good":"warn");
  m.textContent=d.ok?`✓ Роутер отвечает: секций ${d.sections.length}, путей ${d.paths}.`:"✕ "+d.error;
  if(d.ok){ refreshGuard(true); refreshRoutes(true); }
};
document.querySelectorAll("[data-rule]").forEach(c=>c.onchange=()=>saveSettings({rules:{[c.dataset.rule]:c.checked}},c.checked?"Правило включено":"Правило выключено"));
$("wSave").onclick=()=>saveSettings({watch:{enabled:$("wOn").checked,awake:$("wAwake").checked,
  interval:Math.round((+$("wInt").value||5)*60),summary_hour:+$("wHour").value,ignore:$("wIgnore").value}});

// ---- wiring ----
$("locSet").onclick=()=>{ const v=$("locInput").value.trim(); if(v) setLocation(v); };
$("locInput").addEventListener("keydown",e=>{ if(e.key==="Enter"){ const v=e.target.value.trim(); if(v) setLocation(v);} });
$("openLoc").onclick=()=>jpost("/api/open-location-settings",{});
function wireScanButtons(root){
  root.querySelectorAll("button[data-kind]").forEach(b=>b.onclick=()=>runScan(b.dataset.kind));
}
wireScanButtons(document);

document.querySelectorAll("#netFilter button").forEach(b=>b.onclick=()=>{
  netFilter=b.dataset.v;
  document.querySelectorAll("#netFilter button").forEach(x=>x.classList.toggle("on",x===b));
  renderNetworks();
});
$("netSearch").addEventListener("input",e=>{ netQuery=e.target.value.trim(); renderNetworks(); });
document.querySelectorAll("#hostScope button").forEach(b=>b.onclick=()=>{ setHostScope(b.dataset.v); refreshHosts(); });
$("forgetOther").onclick=async()=>{
  const n=$("otherCount").textContent;
  if(!confirm(tr(`Забыть ${n} устройств других роутеров? Их подписи и отметки «своё» пропадут.`))) return;
  const r=await jpost("/api/hosts/forget",{scope:"other"});
  toast(`Забыто устройств: ${r.removed||0}`,"info");
  setHostScope("current");
  await Promise.all([refreshHosts(),refreshState()]);
};

// hotkeys: R — всё, W — Wi‑Fi, D — устройства (не когда печатаешь в поле)
document.addEventListener("keydown",e=>{
  if(e.target.matches("input,textarea")||e.metaKey||e.ctrlKey||e.altKey) return;
  const k={r:"all",к:"all",w:"wifi",ц:"wifi",d:"lan",в:"lan"}[e.key.toLowerCase()];
  if(k){ e.preventDefault(); runScan(k); }
});

let lanWasRunning=false;
async function tick(){
  try{
    await Promise.all([refreshState(),refreshNetworks(),refreshSurvey(),refreshEvents(),refreshChannels()]);
    // a background device scan (timer or network switch) just finished — show its result
    const lanRunning=!!scans.lan?.running;
    if(lanWasRunning && !lanRunning) refreshHosts();
    lanWasRunning=lanRunning;
  }catch(e){ /* keep polling */ }
}
tick();
refreshHosts();
refreshWatch(); refreshGuard(false); refreshRoutes(true); loadSettings();
refreshProblems(); refreshHistory();
setInterval(refreshProblems, 15000);
setInterval(()=>{ if(view==="log") refreshHistory(); }, 20000);
setInterval(tick, 4000);
setInterval(refreshWatch, 20000);
setInterval(()=>refreshGuard(false), 600000);
setInterval(updateScanUI, 1000);    // секунды на кнопках и «обновлено N с назад»
setInterval(refreshHosts, 30000);

// ---- любая <table class="sortable">: клик по заголовку сортирует строки (числа, «мс», «КБ/МБ/ГБ», «3/4») ----
function cellVal(td){
  const t=(td.innerText||"").trim();
  // the cell is read as shown, so the units come in either interface language
  const u={"Б":1,"КБ":1024,"МБ":1048576,"ГБ":1073741824,"ТБ":1099511627776,"B":1,"KB":1024,"MB":1048576,"GB":1073741824,"TB":1099511627776};
  const bytes=[...t.matchAll(/([\d.]+)\s*(ТБ|ГБ|МБ|КБ|Б|TB|GB|MB|KB|B)(?![\wА-яЁё])/g)];
  if(bytes.length) return bytes.reduce((a,m)=>a+parseFloat(m[1])*u[m[2]],0);
  const m=t.match(/^-?[\d.]+/); if(m) return parseFloat(m[0]);
  if(t==="—"||t==="нет ответа"||t===tr("нет ответа")) return -1;
  return t.toLowerCase();
}
const tableSort=new Map();
function sortTable(tb,col,dir){
  const body=tb.tBodies[0]; if(!body) return;
  const rows=[...body.rows].sort((a,b)=>{ const x=cellVal(a.cells[col]||{}), y=cellVal(b.cells[col]||{});
    return (typeof x==="string"||typeof y==="string"?String(x).localeCompare(String(y),"ru",{numeric:true}):x-y)*dir; });
  rows.forEach(r=>body.appendChild(r));
  [...tb.tHead.rows[0].cells].forEach((th,i)=>{ th.dataset.arrow=i===col?(dir<0?"▼":"▲"):""; });
}
document.addEventListener("click",e=>{
  const th=e.target.closest("table.sortable th"); if(!th) return;
  const tb=th.closest("table"), col=th.cellIndex, key=tb.closest("[id]")?.id||"t";
  const prev=tableSort.get(key); const dir=prev&&prev.col===col?-prev.dir:(col===0?1:-1);
  tableSort.set(key,{col,dir}); sortTable(tb,col,dir);
});
// a re-rendered table keeps its sorting
new MutationObserver(()=>{ tableSort.forEach((st,key)=>{ const tb=document.querySelector(`#${key} table.sortable`);
  if(tb&&!tb.dataset.sorted){ tb.dataset.sorted="1"; sortTable(tb,st.col,st.dir); } }); })
  .observe(document.body,{childList:true,subtree:true});
