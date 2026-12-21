#pragma once
// Single-page admin UI, no external assets (works offline, ~6 KB in flash).
static const char kIndexHtml[] PROGMEM = R"HTML(<!doctype html><html lang="pt-BR"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Xô Ads</title><style>
body{font-family:system-ui,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
main{max-width:760px;margin:auto;padding:16px}h1{font-size:22px}
.card{background:#1e293b;border-radius:12px;padding:16px;margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px}
.num{font-size:26px;font-weight:700}.lbl{color:#94a3b8;font-size:13px}
button{background:#2563eb;color:#fff;border:0;border-radius:8px;padding:9px 14px;cursor:pointer}
button.alt{background:#334155}input,textarea,select{width:100%;box-sizing:border-box;margin:4px 0 10px;
padding:9px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#e2e8f0}
label{font-size:13px;color:#94a3b8}.row{display:flex;gap:8px;flex-wrap:wrap}
#msg{color:#fbbf24;min-height:20px}small{color:#94a3b8}
</style></head><body><main>
<h1>🚫 Xô Ads <small id="ver"></small></h1><div id="msg"></div>
<div class="card" id="loginCard" hidden><h3>Entrar</h3>
<label>Senha de administrador</label><input type="password" id="pass">
<button onclick="login()">Entrar</button></div>
<div id="app" hidden>
<div class="card"><div class="grid">
<div><div class="num" id="sTotal">-</div><div class="lbl">consultas</div></div>
<div><div class="num" id="sBlocked">-</div><div class="lbl">bloqueadas</div></div>
<div><div class="num" id="sPct">-</div><div class="lbl">% bloqueado</div></div>
<div><div class="num" id="sCache">-</div><div class="lbl">do cache</div></div>
<div><div class="num" id="sList">-</div><div class="lbl">domínios na lista</div></div>
<div><div class="num" id="sUp">-</div><div class="lbl">uptime (h)</div></div>
</div><p><small id="net"></small></p>
<div class="row"><button onclick="act('pause',{minutes:5})">Pausar 5 min</button>
<button onclick="act('pause',{minutes:30})">Pausar 30 min</button>
<button class="alt" onclick="act('resume',{})">Retomar</button>
<button class="alt" onclick="refresh()">Atualizar</button></div></div>
<div class="card"><h3>Configuração</h3>
<label>Upstream primário</label><input id="up1">
<label>Upstream secundário</label><input id="up2">
<label><input type="checkbox" id="doh" style="width:auto"> Usar DNS-over-HTTPS (mais privado, mais lento)</label>
<label>URL DoH</label><input id="dohurl">
<label>Modo de bloqueio</label><select id="bmode"><option value="0">IP nulo (0.0.0.0)</option>
<option value="1">NXDOMAIN</option></select>
<label><input type="checkbox" id="safes" style="width:auto"> SafeSearch + YouTube restrito</label>
<label><input type="checkbox" id="qlog" style="width:auto"> Registrar consultas recentes (privacidade)</label>
<label>Permitir sempre (separados por vírgula)</label><textarea id="allow" rows="2"></textarea>
<label>Bloquear sempre</label><textarea id="block" rows="2"></textarea>
<label>Registros locais (nome=IP; *.lan=IP)</label><textarea id="local" rows="2"></textarea>
<label>Blocklist pronta (arquivo blocklist.bin do kit)</label><input type="file" id="blfile" accept=".bin">
<div class="row"><button onclick="uploadList()">Enviar blocklist do PC</button></div>
<label>URL da blocklist (opcional, pra atualização automática semanal)</label><input id="blurl">
<div class="row"><button onclick="save()">Salvar</button>
<button class="alt" onclick="act('update-list',{})">Atualizar blocklist agora</button></div></div>
<div class="card"><h3>Consultas recentes</h3><div id="log"><small>Registro desativado.</small></div></div>
<div class="card"><h3>Sistema</h3>
<label>Atualizar firmware (OTA, arquivo .bin)</label><input type="file" id="fw">
<div class="row"><button onclick="ota()">Enviar OTA</button>
<button class="alt" onclick="act('reboot',{})">Reiniciar</button>
<button class="alt" onclick="if(confirm('Apagar todas as configurações?'))act('factory-reset',{})">Reset de fábrica</button>
</div></div></div>
<script>
const $=id=>document.getElementById(id);
async function api(path,body){const r=await fetch(path,{method:body?'POST':'GET',
headers:{'Content-Type':'application/json','X-Requested-With':'fetch'},
body:body?JSON.stringify(body):undefined});
if(r.status==401){$('loginCard').hidden=false;$('app').hidden=true;throw 0}
return r.json()}
async function login(){try{await api('/api/login',{password:$('pass').value});
$('loginCard').hidden=true;$('app').hidden=false;refresh()}catch(e){$('msg').textContent='Senha incorreta.'}}
async function refresh(){try{const s=await api('/api/status');
$('app').hidden=false;$('loginCard').hidden=true;
$('ver').textContent='v'+s.version+(s.protection?'':' — PAUSADO');
$('sTotal').textContent=s.total;$('sBlocked').textContent=s.blocked;
$('sPct').textContent=s.total?Math.round(100*s.blocked/s.total)+'%':'-';
$('sCache').textContent=s.cached;$('sList').textContent=s.listCount;
$('sUp').textContent=(s.uptimeSec/3600).toFixed(1);
$('net').textContent='IP '+s.ip+' · heap livre '+Math.round(s.freeHeap/1024)+' KB · SERVFAIL '+s.servfail;
for(const k of['up1','up2','dohurl','allow','block','local','blurl'])$(k).value=s[k]||'';
$('doh').checked=s.doh;$('safes').checked=s.safes;$('qlog').checked=s.qlog;$('bmode').value=s.bmode;
$('log').innerHTML=s.log.length?s.log.map(e=>'<div>'+(e.b?'🚫':'✅')+' '+e.d+' <small>(.'+e.c+')</small></div>').join(''):'<small>Sem registros.</small>';
}catch(e){}}
async function act(name,body){$('msg').textContent='...';
try{const r=await api('/api/'+name,body);$('msg').textContent=r.message||'OK';refresh()}
catch(e){$('msg').textContent='Erro.'}}
async function save(){act('config',{up1:$('up1').value,up2:$('up2').value,doh:$('doh').checked,
dohurl:$('dohurl').value,bmode:+$('bmode').value,safes:$('safes').checked,qlog:$('qlog').checked,
allow:$('allow').value,block:$('block').value,local:$('local').value,blurl:$('blurl').value})}
async function uploadList(){const f=$('blfile').files[0];
if(!f){$('msg').textContent='Escolha o arquivo blocklist.bin primeiro.';return}
$('msg').textContent='Enviando blocklist...';const fd=new FormData();fd.append('list',f);
try{const r=await fetch('/api/upload-list',{method:'POST',
headers:{'X-Requested-With':'fetch'},body:fd});const j=await r.json();
$('msg').textContent=j.message||'OK';refresh()}
catch(e){$('msg').textContent='Falha no envio da blocklist.'}}
async function ota(){const f=$('fw').files[0];if(!f)return;
$('msg').textContent='Enviando firmware...';const fd=new FormData();fd.append('fw',f);
const r=await fetch('/api/ota',{method:'POST',headers:{'X-Requested-With':'fetch'},body:fd});
$('msg').textContent=r.ok?'OTA OK, reiniciando...':'Falha no OTA.'}
refresh();setInterval(refresh,15000);
</script></main></body></html>)HTML";

static const char kSetupHtml[] PROGMEM = R"HTML(<!doctype html><html lang="pt-BR"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Xô Ads — configuração</title><style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0}
main{max-width:480px;margin:auto;padding:20px}.card{background:#1e293b;border-radius:12px;padding:18px}
input{width:100%;box-sizing:border-box;margin:4px 0 12px;padding:10px;border-radius:8px;
border:1px solid #475569;background:#0f172a;color:#e2e8f0}label{font-size:13px;color:#94a3b8}
button{background:#2563eb;color:#fff;border:0;border-radius:8px;padding:11px 18px;width:100%}
small{color:#94a3b8}</style></head><body><main><div class="card">
<h2>🚫 Xô Ads</h2><p><small>Conecte o aparelho ao seu Wi-Fi de <b>2,4 GHz</b>
(ESP32 não usa 5 GHz) e crie a senha de administrador.</small></p>
<form method="POST" action="/setup">
<label>Nome da rede (SSID)</label><input name="ssid" required list="nets"><datalist id="nets">%NETS%</datalist>
<label>Senha do Wi-Fi</label><input name="wpass" type="password">
<label>Senha de administrador (mín. 8 caracteres)</label>
<input name="apass" type="password" minlength="8" required>
<label>IP fixo (opcional; deixe vazio e reserve no roteador — recomendado)</label>
<input name="sip" placeholder="192.168.1.53">
<label>Gateway (só se usar IP fixo)</label><input name="gw" placeholder="192.168.1.1">
<button>Salvar e reiniciar</button></form>
<p><small>Depois, aponte o DNS do roteador para o IP deste aparelho e
acesse <b>http://xoads.local</b>.</small></p>
</div></main></body></html>)HTML";
