static const char PAGE[] PROGMEM = R"HTML(<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>ESP32 Handshake</title>
<style>body{font:14px system-ui;background:#111;color:#ddd;margin:0;padding:16px}
h1{font-size:18px;margin:0 0 10px}button{background:#256b4a;border:0;color:#fff;padding:8px 12px;border-radius:6px;margin:2px}
input{background:#222;border:1px solid #444;color:#ddd;padding:6px;border-radius:6px;width:64px}
table{width:100%;border-collapse:collapse;margin-top:8px}td,th{padding:6px;border-bottom:1px solid #333;text-align:left;font-size:13px}
tr.sel{background:#26543f}small{color:#888}.box{background:#1a1a1a;border:1px solid #333;border-radius:8px;padding:10px;margin:10px 0}
a{color:#6c9}code{color:#9cf}</style></head><body>
<h1>ESP32 Handshake</h1>
<div class=box id=st>загрузка...</div>
<div class=box><button onclick=scan()>Сканировать</button>
<input id=dur value=60> сек <button onclick=start()>Захват</button> <button onclick=stop()>Стоп</button>
<div><small id=pick>цель не выбрана</small></div>
<div style="margin-top:6px"><input id=apch value=1> <button onclick=setAp()>канал AP</button> <small>переедет точка доступа, Wi-Fi отвалится — переподключись к ESP32-HS</small></div></div>
<div class=box><b>Авторежим</b> <small>сам сканирует и ловит сети по силе сигнала</small>
<div style="margin-top:6px"><input id=autodur value=60> сек на сеть <button onclick=autoOn()>Включить авто</button> <button onclick=autoOff()>Выключить авто</button>
<small>авто стартует сразу, AP и веб выключатся через 5 мин; вернуть — команда <code>auto off</code> в serial-порту</small></div></div>
<table id=t></table>
<div class=box><b>Файлы</b> <small id=free></small><div id=fl>...</div></div>
<script>
let sel=null,ticking=false,offline=false,lastAp=0;
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function req(url,ms){let c=new AbortController(),t=setTimeout(()=>c.abort(),ms||4000);
 try{let r=await fetch(url,{cache:'no-store',signal:c.signal});let x=await r.text();let j=null;try{j=JSON.parse(x)}catch(e){}
  return {ok:r.ok,status:r.status,j:j,txt:x};}finally{clearTimeout(t);}}
async function scan(){let t=document.getElementById('t');t.innerHTML='<tr><td>скан...</td></tr>';
 let r;try{r=await req('/scan',15000)}catch(e){t.innerHTML='<tr><td>нет связи с платой</td></tr>';return;}
 let a=r.j;
 if(!Array.isArray(a)){t.innerHTML='<tr><td>'+(a&&a.err==='busy'?'занято':'скан не удался')+'</td></tr>';return;}
 t.innerHTML='<tr><th>SSID</th><th>BSSID</th><th>ch</th><th>rssi</th></tr>';
 a.forEach(n=>{let row=t.insertRow();row.innerHTML=`<td>${esc(n.s||'<hidden>')}</td><td><code>${esc(n.b)}</code></td><td>${n.c}</td><td>${n.r}</td>`;
  row.onclick=()=>{document.querySelectorAll('tr').forEach(x=>x.classList.remove('sel'));row.classList.add('sel');sel=n;
   document.getElementById('pick').textContent='цель: '+n.b+' ch'+n.c;};});}
async function start(){if(!sel){alert('сначала выбери точку');return}
 let d=document.getElementById('dur').value,r;
 try{r=await req(`/capture?bssid=${sel.b}&ch=${sel.c}&dur=${encodeURIComponent(d)}`,5000)}catch(e){alert('нет связи с платой');return;}
 if(!r.ok||!r.j||!r.j.ok){alert('не запущено: '+((r.j&&r.j.err)||r.status));return;}
 document.getElementById('st').textContent='захват запущен, Wi-Fi может отвалиться — переподключись к ESP32-HS';tick();}
async function stop(){try{await req('/stop',5000)}catch(e){}tick();}
async function autoOn(){let d=document.getElementById('autodur').value;
 if(!confirm('Включить авторежим? До '+d+' с на сеть. Он стартует сразу; через 5 минут AP и веб выключатся, вернуть — команда auto off в serial-порту.'))return;
 let r;try{r=await req('/auto?dur='+encodeURIComponent(d),5000)}catch(e){alert('нет связи с платой');return;}
 if(!r.ok||!r.j||!r.j.ok){alert('не запущено: '+((r.j&&r.j.err)||r.status));return;}
 tick();}
async function autoOff(){let r;try{r=await req('/auto?off=1',5000)}catch(e){alert('нет связи с платой');return;}
 if(!r.ok||!r.j||!r.j.ok){alert('не выключено: '+((r.j&&r.j.err)||r.status));return;}
 tick();}
async function setAp(){let c=document.getElementById('apch').value,r;
 try{r=await req('/ap?ch='+encodeURIComponent(c),6000)}catch(e){alert('нет связи с платой');return;}
 if(!r.ok||!r.j||!r.j.ok){alert('не сменено: '+((r.j&&r.j.err)||r.status));return;}
 tick();}
async function tick(){if(ticking)return;ticking=true;try{
 let r=await req('/status',4000);if(!r.ok||!r.j)throw 0;let s=r.j;
 if(s.ap!==lastAp){lastAp=s.ap;document.getElementById('apch').value=s.ap;}
 document.getElementById('st').innerHTML=(s.cap?'<b style=color:#6c9>ЗАХВАТ</b>':'ожидание')+
 ` | канал ${s.ch} | канал AP ${s.ap} | кадров ${s.n} | M1 ${s.m1} M2 ${s.m2} M3 ${s.m3} M4 ${s.m4} PMKID ${s.p}`+
 (s.cap?` | осталось ${s.left}s`:s.file?` | файл <code>${esc(s.file)}</code>`+(s.file.endsWith('_nowork.pcap')?' <b style=color:#e66>NOWORK</b>':''):'')+
 (s.auto?` | <b style=color:#fc6>АВТО</b> ${s.autoLeft?s.autoLeft+'s до выкл. AP':'AP выкл'} (${s.autoDur}s/сеть)`:'' )+
 (s.ip?` | AP <code>http://${esc(s.ip)}</code>`:'')+(s.err?` | tx err ${s.err}`:'')+
 (s.ce?` | <b style=color:#e66>ошибка: ${esc(s.ce)}</b>`:'');
 let f=await req('/files',4000);if(!f.ok||!f.j||!Array.isArray(f.j.list))throw 0;
 document.getElementById('free').textContent=(f.j.free/1024).toFixed(0)+' КБ свободно';
 let h='';f.j.list.forEach(x=>{let nw=x.n.endsWith('_nowork.pcap');h+=`<div><a href="/download?f=${encodeURIComponent(x.n)}">${esc(x.n)}</a> <small>${x.s} B</small>${nw?' <b style=color:#e66>NOWORK</b>':''} <a href="#" data-n="${esc(x.n)}" onclick="del(this.dataset.n);return false">[x]</a></div>`});
 document.getElementById('fl').innerHTML=h||'пусто';offline=false;
 }catch(e){if(!offline){offline=true;document.getElementById('st').innerHTML='<b style=color:#e66>нет связи с платой</b> — переподключись к Wi-Fi ESP32-HS';}}
 finally{ticking=false;}}
async function del(n){let r;try{r=await req('/delete?f='+encodeURIComponent(n),4000)}catch(e){alert('нет связи с платой');return;}
 if(!r.ok||!r.j||!r.j.ok)alert('не удалено: '+((r.j&&r.j.err)||r.status));tick();}
setInterval(tick,1500);tick();
</script></body></html>)HTML";
