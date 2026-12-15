// Interface language. Russian is the source text of the app (page, scripts and the server's messages);
// English is applied where the text reaches the screen: every text node and the title / placeholder /
// aria-label of every element is passed through the phrase table in i18n/en.js, then numbers with units.
// New and changed nodes are translated as the app renders them (MutationObserver).
(function(){
  const CY="А-Яа-яЁё";
  const HAS_CY=new RegExp("["+CY+"]");
  let lang=null;
  try{ lang=localStorage.getItem("bjorn.lang"); }catch(e){}
  if(lang!=="ru" && lang!=="en") lang=(navigator.language||"").toLowerCase().startsWith("ru")?"ru":"en";
  document.documentElement.lang=lang;
  window.LANG=lang;

  let PHRASE=null, MAP=null, LOW=Object.create(null);
  // numbers with Russian units: «88 мс», «6.1 ч», «уже 6 ч», «2м назад», «12 КБ»
  const UNITS=[
    [/(\d)\s?мс(?![А-Яа-яЁё])/g,"$1 ms"], [/(\d)\s?мин(?![А-Яа-яЁё])/g,"$1 min"], [/(\d)\s?ч(?![А-Яа-яЁё])/g,"$1 h"],
    [/(\d)\s?дн(?![А-Яа-яЁё])/g,"$1 d"], [/(\d)\s?д(?![А-Яа-яЁё])/g,"$1 d"], [/(\d)\s?с(?![А-Яа-яЁё])/g,"$1 s"],
    [/(\d)\s?м(?![А-Яа-яЁё])/g,"$1 min"],
    [/(\d)\s?ТБ(?![А-Яа-яЁё])/g,"$1 TB"], [/(\d)\s?ГБ(?![А-Яа-яЁё])/g,"$1 GB"], [/(\d)\s?МБ(?![А-Яа-яЁё])/g,"$1 MB"],
    [/(\d)\s?КБ(?![А-Яа-яЁё])/g,"$1 KB"], [/(\d)\s?Б(?![А-Яа-яЁё])/g,"$1 B"],
    [/(\d)\s?обр\./g,"$1 calls"], [/(?<![А-Яа-яЁё])назад(?![А-Яа-яЁё])/g,"ago"],
    // the short words that join numbers: «3 из 12», «за 24 ч», «с 2026-12-01», «и 5»
    [/(\d)\s+из\s+(\d)/g,"$1 of $2"], [/(?<![А-Яа-яЁё])из\s+(\d)/g,"of $1"], [/(?<![А-Яа-яЁё])за\s+(\d)/g,"in $1"],
    [/(?<![А-Яа-яЁё])с\s+(?=\d)/g,"since "], [/(?<![А-Яа-яЁё])и\s+(?=\d)/g,"and "], [/(?<![А-Яа-яЁё])в\s+(?=\d)/g,"at "],
  ];
  const MONTHS={"янв.":"Jan","февр.":"Feb","мар.":"Mar","апр.":"Apr","мая":"May","июн.":"Jun","июл.":"Jul","авг.":"Aug","сент.":"Sep","окт.":"Oct","нояб.":"Nov","дек.":"Dec"};

  function build(){
    const src=window.I18N_EN||{};
    MAP=Object.create(null);
    // one-letter keys («с», «и», «в») would eat words inside untranslated text: the number rules below cover them
    const keys=Object.keys(src).filter(k=>k.length>=2 && src[k]);
    // exact case first; otherwise the same phrase in another case («Облако…» inside a sentence as «облако…»)
    for(const k of keys){ MAP[k]=src[k]; const l=k.toLowerCase(); if(!(l in LOW)) LOW[l]=src[k]; }
    keys.sort((a,b)=>b.length-a.length);
    const esc=s=>s.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
    PHRASE=keys.length?new RegExp("(?<!["+CY+"])(?:"+keys.map(esc).join("|")+")(?!["+CY+"])","gi"):null;
  }
  function look(m){
    if(m in MAP) return MAP[m];
    const v=LOW[m.toLowerCase()]; if(v===undefined) return m;
    const up=m[0]!==m[0].toLowerCase();
    return up?v.charAt(0).toUpperCase()+v.slice(1):v.charAt(0).toLowerCase()+v.slice(1);
  }
  function tr(s){
    if(lang!=="en" || !s || !HAS_CY.test(s)) return s;
    if(!MAP) build();
    let out=PHRASE?s.replace(PHRASE,look):s;
    if(HAS_CY.test(out)){
      for(const [re,to] of UNITS) out=out.replace(re,to);
      out=out.replace(/(\d)\s(янв\.|февр\.|мар\.|апр\.|мая|июн\.|июл\.|авг\.|сент\.|окт\.|нояб\.|дек\.)(?![А-Яа-яЁё])/g,(m,d,mo)=>d+" "+MONTHS[mo]);
    }
    return out.replace(/«/g,"\u201c").replace(/»/g,"\u201d");   // English quotes
  }
  window.tr=tr;

  const ATTRS=["title","placeholder","aria-label"];
  function trEl(el){
    for(const a of ATTRS){ const v=el.getAttribute&&el.getAttribute(a); if(v){ const t=tr(v); if(t!==v) el.setAttribute(a,t); } }
    if(el.tagName==="INPUT" && (el.type==="button"||el.type==="submit") && el.value){ const t=tr(el.value); if(t!==el.value) el.value=t; }
  }
  function walk(root){
    if(root.nodeType===3){ const t=tr(root.nodeValue); if(t!==root.nodeValue) root.nodeValue=t; return; }
    if(root.nodeType!==1 && root.nodeType!==9 && root.nodeType!==11) return;
    if(root.nodeType===1){ if(root.tagName==="SCRIPT"||root.tagName==="STYLE"||root.tagName==="TEXTAREA") return; trEl(root); }
    const w=document.createTreeWalker(root,NodeFilter.SHOW_ELEMENT|NodeFilter.SHOW_TEXT);
    let n;
    while((n=w.nextNode())){
      if(n.nodeType===3){
        const p=n.parentNode; if(p&&(p.tagName==="SCRIPT"||p.tagName==="STYLE"||p.tagName==="TEXTAREA")) continue;
        const t=tr(n.nodeValue); if(t!==n.nodeValue) n.nodeValue=t;
      } else trEl(n);
    }
  }
  window.trWalk=walk;

  function start(){
    if(lang!=="en") return;
    document.title=tr(document.title);
    walk(document.body);
    new MutationObserver(muts=>{
      for(const m of muts){
        if(m.type==="characterData") walk(m.target);
        else if(m.type==="attributes") trEl(m.target);
        else for(const n of m.addedNodes) walk(n);
      }
    }).observe(document.body,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:ATTRS});
  }
  if(document.readyState==="loading") document.addEventListener("DOMContentLoaded",start); else start();

  // the switch in the header: RU | EN; the page reloads in the chosen language
  document.addEventListener("click",e=>{
    const b=e.target.closest("[data-lang]"); if(!b) return;
    try{ localStorage.setItem("bjorn.lang",b.dataset.lang); }catch(err){}
    location.reload();
  });
  document.addEventListener("DOMContentLoaded",()=>{
    for(const b of document.querySelectorAll("[data-lang]")) b.classList.toggle("on",b.dataset.lang===lang);
  });
  // the server writes Telegram, the journal file and CSV in the same language: tell it when it differs
  fetch("/api/settings").then(r=>r.json()).then(d=>{
    if(((d.settings||{}).ui||{}).lang===lang) return;
    return fetch("/api/settings",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({ui:{lang}})});
  }).catch(()=>{});
})();
