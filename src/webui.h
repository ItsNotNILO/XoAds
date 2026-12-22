#pragma once
// Single-page admin UI, no external assets (works offline).
// Bilingual PT/EN with inline SVG flags; PT is the default and the
// choice is remembered in localStorage.
static const char kIndexHtml[] PROGMEM = R"HTML(<!doctype html><html lang="pt-BR"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Xô Ads</title><style>
body{font-family:system-ui,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
main{max-width:760px;margin:auto;padding:16px}h1{font-size:22px}
.card{background:#1e293b;border-radius:12px;padding:16px;margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px}
.num{font-size:26px;font-weight:700}.lbl{color:#94a3b8;font-size:13px}
button{background:#2563eb;color:#fff;border:0;border-radius:8px;padding:9px 14px;cursor:pointer}
button.alt{background:#334155}button.small{padding:3px 9px;font-size:12px;margin-left:8px}
input,textarea,select{width:100%;box-sizing:border-box;margin:4px 0 10px;
padding:9px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#e2e8f0}
label{font-size:13px;color:#94a3b8}.row{display:flex;gap:8px;flex-wrap:wrap}
#msg{color:#fbbf24;min-height:20px}small{color:#94a3b8}
.top{display:flex;justify-content:space-between;align-items:center;gap:10px}
.lang{display:flex;gap:6px}.lang button{background:#334155;padding:6px 8px;line-height:0;opacity:.45}
.lang button.on{opacity:1;outline:2px solid #e2e8f0}
#updateBar{background:#14532d;border-radius:12px;padding:12px 16px;margin:12px 0}
.cat{display:flex;align-items:center;gap:8px;padding:6px 0;font-size:15px;color:#e2e8f0}
.cat input{width:auto;margin:0}.diag{font-size:14px;line-height:1.7}
.topRight{display:flex;gap:8px;align-items:center}
.warn{border-left:4px solid #f59e0b;padding:10px 14px}
#storageAlert{background:#7f1d1d;border-radius:12px;padding:12px 16px;margin:12px 0}
</style></head><body><main>
<div class="top"><h1>🚫 Xô Ads <small id="ver"></small></h1>
<div class="topRight"><button id="logoutBtn" class="alt" hidden onclick="logout()" data-i18n="logout"></button><div class="lang">
<button id="langPt" onclick="setLang('pt')" title="Português" aria-label="Português"><svg width="30" height="21" viewBox="0 0 30 21"><rect width="30" height="21" fill="#009c3b"/><polygon points="15,2 28,10.5 15,19 2,10.5" fill="#ffdf00"/><circle cx="15" cy="10.5" r="4.2" fill="#002776"/></svg></button>
<button id="langEn" onclick="setLang('en')" title="English" aria-label="English"><svg width="30" height="21" viewBox="0 0 30 21"><rect width="30" height="21" fill="#fff"/><g fill="#b22234"><rect width="30" height="3"/><rect y="6" width="30" height="3"/><rect y="12" width="30" height="3"/><rect y="18" width="30" height="3"/></g><rect width="13" height="11" fill="#3c3b6e"/><g fill="#fff"><circle cx="3" cy="3" r="1"/><circle cx="7" cy="3" r="1"/><circle cx="11" cy="3" r="1"/><circle cx="5" cy="6" r="1"/><circle cx="9" cy="6" r="1"/><circle cx="3" cy="9" r="1"/><circle cx="7" cy="9" r="1"/><circle cx="11" cy="9" r="1"/></g></svg></button>
</div></div></div>
<div id="msg"></div>
<div id="updateBar" hidden></div>
<div class="card" id="loginCard" hidden><h3 data-i18n="login"></h3>
<label data-i18n="adminPass"></label><input type="password" id="pass">
<button onclick="login()" data-i18n="login"></button></div>
<div id="app" hidden>
<div id="storageAlert" hidden></div>
<div class="card"><div class="grid">
<div><div class="num" id="sTotal">-</div><div class="lbl" data-i18n="queries"></div></div>
<div><div class="num" id="sBlocked">-</div><div class="lbl" data-i18n="blocked"></div></div>
<div><div class="num" id="sPct">-</div><div class="lbl" data-i18n="pctBlocked"></div></div>
<div><div class="num" id="sCache">-</div><div class="lbl" data-i18n="fromCache"></div></div>
<div><div class="num" id="sList">-</div><div class="lbl" data-i18n="listDomains"></div></div>
<div><div class="num" id="sUp">-</div><div class="lbl" data-i18n="uptime"></div></div>
</div><p><small id="net"></small></p>
<div class="row"><button onclick="act('pause',{minutes:5})" data-i18n="pause5"></button>
<button onclick="act('pause',{minutes:30})" data-i18n="pause30"></button>
<button class="alt" onclick="act('resume',{})" data-i18n="resume"></button>
<button class="alt" onclick="refresh()" data-i18n="refresh"></button></div></div>
<div class="card warn"><small data-i18n="bypassWarn"></small></div>
<div class="card"><h3 data-i18n="categories"></h3>
<p><small data-i18n="categoriesHint"></small></p>
<p><small data-i18n="categoriesSide"></small></p>
<label class="cat"><input type="checkbox" id="cat1"> 🔞 <span data-i18n="catAdult"></span></label>
<label class="cat"><input type="checkbox" id="cat2"> 🎰 <span data-i18n="catGambling"></span></label>
<label class="cat"><input type="checkbox" id="cat4"> 📱 <span data-i18n="catSocial"></span></label>
<label class="cat"><input type="checkbox" id="cat8"> 🎬 <span data-i18n="catStreaming"></span></label>
<label class="cat"><input type="checkbox" id="cat16"> 🎮 <span data-i18n="catGames"></span></label>
<label class="cat"><input type="checkbox" id="cat32"> 🦠 <span data-i18n="catMalware"></span></label>
<div class="row"><button onclick="saveCats()" data-i18n="save"></button></div></div>
<div class="card"><h3 data-i18n="config"></h3>
<label data-i18n="upstream1"></label><input id="up1">
<label data-i18n="upstream2"></label><input id="up2">
<label><input type="checkbox" id="doh" style="width:auto"> <span data-i18n="useDoh"></span></label><br>
<label><input type="checkbox" id="dohstrict" style="width:auto"> <span data-i18n="dohStrict"></span></label>
<label data-i18n="dohUrl"></label><input id="dohurl">
<p><small data-i18n="dohHint"></small></p>
<label data-i18n="blockMode"></label><select id="bmode"><option value="0">IP nulo / Null IP (0.0.0.0)</option>
<option value="1">NXDOMAIN</option></select>
<label><input type="checkbox" id="safes" style="width:auto"> <span data-i18n="safeSearch"></span></label><br>
<label><input type="checkbox" id="rebind" style="width:auto"> <span data-i18n="rebind"></span></label><br>
<label><input type="checkbox" id="qlog" style="width:auto"> <span data-i18n="queryLog"></span></label>
<label data-i18n="allowAlways"></label><textarea id="allow" rows="2"></textarea>
<p><small data-i18n="allowHint"></small></p>
<label data-i18n="blockAlways"></label><textarea id="block" rows="2"></textarea>
<label data-i18n="localRecords"></label><textarea id="local" rows="2"></textarea>
<label data-i18n="readyList"></label><input type="file" id="blfile" accept=".bin">
<div class="row"><button onclick="uploadList()" data-i18n="uploadList"></button></div>
<label data-i18n="listUrl"></label><input id="blurl">
<div class="row"><button onclick="save()" data-i18n="save"></button>
<button class="alt" onclick="act('update-list',{})" data-i18n="updateListNow"></button></div></div>
<div class="card"><h3 data-i18n="diagnostics"></h3>
<div class="diag" id="diag">-</div>
<div class="row"><button class="alt" onclick="selfTest()" data-i18n="selfTest"></button></div>
<div class="diag" id="diagResult"></div></div>
<div class="card"><h3 data-i18n="recent"></h3><div id="log"></div></div>
<div class="card"><h3 data-i18n="backup"></h3>
<p><small data-i18n="backupHint"></small></p>
<div class="row"><button class="alt" onclick="exportBackup()" data-i18n="exportBackup"></button></div>
<label data-i18n="importBackup"></label><input type="file" id="bkfile" accept=".json,application/json">
<div class="row"><button onclick="importBackup()" data-i18n="importBtn"></button></div></div>
<div class="card"><h3 data-i18n="accountWifi"></h3>
<label data-i18n="curAdminPass"></label><input type="password" id="curAdminPass" autocomplete="current-password">
<label data-i18n="newAdminPass"></label><input type="password" id="newAdminPass" autocomplete="new-password">
<label data-i18n="confirmAdminPass"></label><input type="password" id="confirmAdminPass" autocomplete="new-password">
<div class="row"><button onclick="changeAdmin()" data-i18n="changeAdminBtn"></button></div>
<label data-i18n="wifiSsid"></label><input id="wifiSsid" autocomplete="off">
<label data-i18n="wifiPass"></label><input type="password" id="wifiPassNew" autocomplete="off">
<p><small data-i18n="wifiHint"></small></p>
<div class="row"><button onclick="changeWifi()" data-i18n="changeWifiBtn"></button></div></div>
<div class="card"><h3 data-i18n="system"></h3>
<label data-i18n="otaLabel"></label><input type="file" id="fw">
<div class="row"><button onclick="ota()" data-i18n="sendOta"></button>
<button class="alt" onclick="act('reboot',{})" data-i18n="reboot"></button>
<button class="alt" onclick="if(confirm(t('confirmReset')))act('factory-reset',{})" data-i18n="factoryReset"></button>
</div></div></div>
<script>
const $=id=>document.getElementById(id);
const I18N={
pt:{login:'Entrar',adminPass:'Senha de administrador',queries:'consultas',blocked:'bloqueadas',
pctBlocked:'% bloqueado',fromCache:'do cache',listDomains:'domínios na lista',uptime:'uptime (h)',
pause5:'Pausar 5 min',pause30:'Pausar 30 min',resume:'Retomar',refresh:'Atualizar',
categories:'Bloquear por categoria',categoriesHint:'Listas curadas dos domínios mais conhecidos de cada categoria — cobertura forte, mas não total. Adulto também força SafeSearch e YouTube restrito.',
catAdult:'Adulto (pornografia)',catGambling:'Apostas e cassino',catSocial:'Redes sociais',
catStreaming:'Streaming de vídeo e música',catGames:'Jogos online',catMalware:'Malware e phishing reforçado',
config:'Configuração',upstream1:'Upstream primário',upstream2:'Upstream secundário',
useDoh:'Usar DNS-over-HTTPS (mais privado, mais lento)',dohStrict:'DoH estrito (sem fallback pra UDP comum)',dohUrl:'URL DoH',
dohHint:'Certificado TLS validado. Se o DoH falhar, as consultas caem pra UDP comum e podem vazar em claro — ligue o modo estrito pra impedir isso (falha vira erro). Provedores suportados: Quad9, Cloudflare, Google e outros com CA conhecida.',
blockMode:'Modo de bloqueio',safeSearch:'SafeSearch + YouTube restrito',
rebind:'Proteção contra DNS rebinding (recomendado)',
queryLog:'Registrar consultas recentes (privacidade)',
allowAlways:'Permitir sempre (separados por vírgula)',blockAlways:'Bloquear sempre',
localRecords:'Registros locais (nome=IP; *.lan=IP)',
readyList:'Blocklist pronta (arquivo blocklist.bin do kit)',uploadList:'Enviar blocklist do PC',
listUrl:'URL da blocklist (opcional, pra atualização automática semanal)',save:'Salvar',
updateListNow:'Atualizar blocklist agora',diagnostics:'Diagnóstico',selfTest:'Rodar autoteste',
recent:'Consultas recentes',backup:'Backup da configuração',
backupHint:'Exporta as configurações em JSON, sem senha de administrador e sem senha do Wi-Fi.',
exportBackup:'Exportar backup',importBackup:'Importar backup (arquivo JSON)',importBtn:'Importar',
system:'Sistema',otaLabel:'Atualizar firmware (OTA, arquivo .bin)',sendOta:'Enviar OTA',
reboot:'Reiniciar',factoryReset:'Reset de fábrica',confirmReset:'Apagar todas as configurações?',
paused:'PAUSADO',wrongPass:'Senha incorreta.',error:'Erro.',ok:'OK',
freeHeap:'heap livre',noLog:'Registro desativado.',noRecords:'Sem registros.',
allowThis:'Liberar',chooseList:'Escolha o arquivo blocklist.bin primeiro.',
sendingList:'Enviando blocklist...',listFail:'Falha no envio da blocklist.',
sendingFw:'Enviando firmware...',otaOk:'OTA OK, reiniciando...',otaFail:'Falha no OTA.',
wifiSignal:'Sinal do Wi-Fi',latency:'Latência do upstream',lastList:'Última atualização da lista',
never:'nunca',testing:'Testando...',chooseBackup:'Escolha o arquivo de backup primeiro.',
updateAvail:'Versão nova disponível',download:'baixar',current:'atual',
logout:'Sair',accountWifi:'Conta e Wi-Fi',curAdminPass:'Senha de administrador atual',
newAdminPass:'Nova senha de administrador (mín. 8 caracteres)',confirmAdminPass:'Confirmar nova senha',
changeAdminBtn:'Trocar senha',wifiSsid:'Nome da nova rede Wi-Fi (SSID, 2,4 GHz)',wifiPass:'Senha do Wi-Fi',
wifiHint:'Ao trocar o Wi-Fi o aparelho salva e reinicia. Se o SSID ou a senha estiverem errados, ele não conecta e abre a rede de recuperação (setup) — você precisará reconfigurar por ela.',
changeWifiBtn:'Trocar Wi-Fi e reiniciar',
wifiConfirm:'Trocar o Wi-Fi e reiniciar agora? Se SSID/senha estiverem errados, o aparelho cai na rede de recuperação (setup).',
passTooShort:'A nova senha precisa de pelo menos 8 caracteres.',
passMismatch:'A confirmação não bate com a nova senha.',fillFields:'Preencha os campos obrigatórios.',
bypassWarn:'⚠️ DNS via IPv6 e Private DNS (Android/DoT) contornam o bloqueio — desative-os nos aparelhos/roteador. Este painel é HTTP na sua rede local: não exponha à internet nem faça port-forward.',
storageError:'Erro de armazenamento',
categoriesSide:'Efeitos colaterais: Redes sociais também bloqueia WhatsApp, Telegram e Discord; Jogos também bloqueia Steam, Epic, Ubisoft e Riot (lojas, login e atualizações).',
allowHint:'A lista de permitidos não vence o SafeSearch/YouTube restrito.',
on:'ligado',off:'desligado',none:'nenhuma',ipv6Dns:'DNS IPv6',
backupSummary:'Resumo do backup que será aplicado:',backupApplyQ:'Aplicar estas configurações?',
cancelled:'Cancelado — nada foi enviado.',sumUp:'Upstreams',sumCats:'Categorias ligadas',
sumAllow:'Permitir sempre',sumBlock:'Bloquear sempre',sumLocal:'Registros locais',
sumStatic:'IP fixo',sumEntries:'itens',sumBlockMode:'Modo de bloqueio',sumListUrl:'URL da blocklist',
code_invalid_config:'Configuração inválida — confira os campos.',
code_rate_limited:'Muitas tentativas. Aguarde um pouco e tente de novo.',
code_wrong_password:'Senha incorreta.',code_saved:'Salvo.',code_paused:'Proteção pausada.',
code_resumed:'Proteção retomada.',code_rebooting:'Reiniciando…',
code_list_updated:'Blocklist atualizada.',code_list_invalid:'Blocklist inválida.',
code_backup_restored:'Backup restaurado.',code_backup_invalid:'Backup inválido.',
code_domain_allowed:'Domínio liberado.',code_domain_invalid:'Domínio inválido.',
code_password_changed:'Senha alterada.',
code_wifi_saved:'Wi-Fi salvo — reiniciando e conectando na nova rede…',
code_ota_ok:'OTA OK, reiniciando…',code_ota_invalid:'Arquivo de firmware inválido.',
code_downgrade_refused:'Downgrade recusado: versão mais antiga que a atual.',
code_too_large:'Arquivo grande demais.',code_unauthorized:'Sessão expirada — entre de novo.',
code_csrf:'Requisição recusada (CSRF). Recarregue a página e tente de novo.'},
en:{login:'Log in',adminPass:'Admin password',queries:'queries',blocked:'blocked',
pctBlocked:'% blocked',fromCache:'from cache',listDomains:'domains in list',uptime:'uptime (h)',
pause5:'Pause 5 min',pause30:'Pause 30 min',resume:'Resume',refresh:'Refresh',
categories:'Block by category',categoriesHint:'Curated lists of the best-known domains in each category — strong coverage, not total. Adult also forces SafeSearch and YouTube Restricted.',
catAdult:'Adult (pornography)',catGambling:'Gambling and casino',catSocial:'Social networks',
catStreaming:'Video and music streaming',catGames:'Online games',catMalware:'Extra malware and phishing',
config:'Settings',upstream1:'Primary upstream',upstream2:'Secondary upstream',
useDoh:'Use DNS-over-HTTPS (more private, slower)',dohStrict:'Strict DoH (no fallback to plain UDP)',dohUrl:'DoH URL',
dohHint:'TLS certificate is validated. If DoH fails, queries fall back to plain UDP and may leak in clear text — enable strict mode to prevent that (failure becomes an error). Supported providers: Quad9, Cloudflare, Google and others with a known CA.',
blockMode:'Block mode',safeSearch:'SafeSearch + YouTube Restricted',
rebind:'DNS rebinding protection (recommended)',
queryLog:'Log recent queries (privacy)',
allowAlways:'Always allow (comma-separated)',blockAlways:'Always block',
localRecords:'Local records (name=IP; *.lan=IP)',
readyList:'Ready blocklist (blocklist.bin from the kit)',uploadList:'Upload blocklist from PC',
listUrl:'Blocklist URL (optional, for weekly auto-update)',save:'Save',
updateListNow:'Update blocklist now',diagnostics:'Diagnostics',selfTest:'Run self-test',
recent:'Recent queries',backup:'Settings backup',
backupHint:'Exports settings as JSON, without the admin password and without the Wi-Fi password.',
exportBackup:'Export backup',importBackup:'Import backup (JSON file)',importBtn:'Import',
system:'System',otaLabel:'Update firmware (OTA, .bin file)',sendOta:'Send OTA',
reboot:'Reboot',factoryReset:'Factory reset',confirmReset:'Erase all settings?',
paused:'PAUSED',wrongPass:'Wrong password.',error:'Error.',ok:'OK',
freeHeap:'free heap',noLog:'Logging disabled.',noRecords:'No records.',
allowThis:'Allow',chooseList:'Choose the blocklist.bin file first.',
sendingList:'Uploading blocklist...',listFail:'Blocklist upload failed.',
sendingFw:'Uploading firmware...',otaOk:'OTA OK, rebooting...',otaFail:'OTA failed.',
wifiSignal:'Wi-Fi signal',latency:'Upstream latency',lastList:'Last list update',
never:'never',testing:'Testing...',chooseBackup:'Choose the backup file first.',
updateAvail:'New version available',download:'download',current:'current',
logout:'Log out',accountWifi:'Account and Wi-Fi',curAdminPass:'Current admin password',
newAdminPass:'New admin password (8+ characters)',confirmAdminPass:'Confirm new password',
changeAdminBtn:'Change password',wifiSsid:'New Wi-Fi network name (SSID, 2.4 GHz)',wifiPass:'Wi-Fi password',
wifiHint:'Changing Wi-Fi saves and reboots the device. If the SSID or password is wrong, it will not connect and will open the recovery (setup) network — you will need to reconfigure through it.',
changeWifiBtn:'Change Wi-Fi and reboot',
wifiConfirm:'Change Wi-Fi and reboot now? If the SSID/password is wrong, the device falls back to the recovery (setup) network.',
passTooShort:'The new password needs at least 8 characters.',
passMismatch:'The confirmation does not match the new password.',fillFields:'Fill in the required fields.',
bypassWarn:'⚠️ IPv6 DNS and Private DNS (Android/DoT) bypass the blocking — disable them on devices/router. This panel is HTTP on your local network: do not expose it to the internet or port-forward it.',
storageError:'Storage error',
categoriesSide:'Side effects: Social networks also blocks WhatsApp, Telegram and Discord; Online games also blocks Steam, Epic, Ubisoft and Riot (stores, logins and updates).',
allowHint:'The always-allow list does not override SafeSearch/YouTube Restricted.',
on:'on',off:'off',none:'none',ipv6Dns:'IPv6 DNS',
backupSummary:'Summary of the backup to be applied:',backupApplyQ:'Apply these settings?',
cancelled:'Cancelled — nothing was sent.',sumUp:'Upstreams',sumCats:'Categories on',
sumAllow:'Always allow',sumBlock:'Always block',sumLocal:'Local records',
sumStatic:'Static IP',sumEntries:'items',sumBlockMode:'Block mode',sumListUrl:'Blocklist URL',
code_invalid_config:'Invalid settings — check the fields.',
code_rate_limited:'Too many attempts. Wait a bit and try again.',
code_wrong_password:'Wrong password.',code_saved:'Saved.',code_paused:'Protection paused.',
code_resumed:'Protection resumed.',code_rebooting:'Rebooting…',
code_list_updated:'Blocklist updated.',code_list_invalid:'Invalid blocklist.',
code_backup_restored:'Backup restored.',code_backup_invalid:'Invalid backup.',
code_domain_allowed:'Domain allowed.',code_domain_invalid:'Invalid domain.',
code_password_changed:'Password changed.',
code_wifi_saved:'Wi-Fi saved — rebooting and joining the new network…',
code_ota_ok:'OTA OK, rebooting…',code_ota_invalid:'Invalid firmware file.',
code_downgrade_refused:'Downgrade refused: older than the current version.',
code_too_large:'File too large.',code_unauthorized:'Session expired — log in again.',
code_csrf:'Request refused (CSRF). Reload the page and try again.'}};
let lang=localStorage.getItem('xoads-lang')||'pt';
function t(k){return (I18N[lang]&&I18N[lang][k])||I18N.pt[k]||k}
function setLang(l){lang=l;localStorage.setItem('xoads-lang',l);
document.documentElement.lang=l=='pt'?'pt-BR':'en';
document.querySelectorAll('[data-i18n]').forEach(e=>e.textContent=t(e.dataset.i18n));
$('langPt').className=l=='pt'?'on':'';$('langEn').className=l=='en'?'on':'';
if(lastStatus)render(lastStatus)}
let lastStatus=null;
let dirty=false;
const FORM_IDS=['up1','up2','doh','dohstrict','dohurl','bmode','safes','rebind','qlog',
'allow','block','local','blurl','cat1','cat2','cat4','cat8','cat16','cat32'];
for(const id of FORM_IDS){$(id).addEventListener('input',()=>dirty=true);
$(id).addEventListener('change',()=>dirty=true)}
function esc(x){return String(x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function msgOf(r){if(!r||typeof r!=='object')return t('ok');
if(r.code&&I18N[lang]['code_'+r.code])return I18N[lang]['code_'+r.code];
if(r.message)return r.message;return r.ok===false?t('error'):t('ok')}
function errMsg(e){return e&&e.unauth?t('code_unauthorized'):t('error')}
async function api(path,body){const r=await fetch(path,{method:body?'POST':'GET',
headers:{'Content-Type':'application/json','X-Requested-With':'fetch'},
body:body?JSON.stringify(body):undefined});
if(r.status==401){$('loginCard').hidden=false;$('app').hidden=true;$('logoutBtn').hidden=true;throw{unauth:true}}
return r.json()}
async function login(){$('msg').textContent='...';
try{const r=await fetch('/api/login',{method:'POST',
headers:{'Content-Type':'application/json','X-Requested-With':'fetch'},
body:JSON.stringify({password:$('pass').value})});
let j=null;try{j=await r.json()}catch(e){}
if(!r.ok||(j&&j.ok===false)){$('msg').textContent=j?msgOf(j):t('wrongPass');return}
$('pass').value='';$('msg').textContent='';dirty=false;
$('loginCard').hidden=true;$('app').hidden=false;refresh()}
catch(e){$('msg').textContent=t('error')}}
function render(s){lastStatus=s;
$('app').hidden=false;$('loginCard').hidden=true;$('logoutBtn').hidden=false;
if(s.storageError){$('storageAlert').hidden=false;$('storageAlert').textContent='⚠️ '+t('storageError')+': '+s.storageError}else $('storageAlert').hidden=true;
$('ver').textContent='v'+s.version+(s.protection?'':' — '+t('paused'));
$('sTotal').textContent=s.total;$('sBlocked').textContent=s.blocked;
$('sPct').textContent=s.total?Math.round(100*s.blocked/s.total)+'%':'-';
$('sCache').textContent=s.cached;$('sList').textContent=s.listCount;
$('sUp').textContent=(s.uptimeSec/3600).toFixed(1);
$('net').textContent='IP '+s.ip+' · '+t('freeHeap')+' '+Math.round(s.freeHeap/1024)+' KB · SERVFAIL '+s.servfail;
if(!dirty){for(const k of['up1','up2','dohurl','allow','block','local','blurl'])
if(document.activeElement!==$(k))$(k).value=s[k]||'';
$('doh').checked=s.doh;$('dohstrict').checked=!!s.dohstrict;$('safes').checked=s.safes;$('rebind').checked=s.rebind;
$('qlog').checked=s.qlog;$('bmode').value=s.bmode;
for(const bit of[1,2,4,8,16,32])$('cat'+bit).checked=!!(s.cats&bit)}
$('diag').innerHTML=t('wifiSignal')+': <b>'+s.rssi+' dBm</b> ('+esc(s.ssid)+')<br>'+
t('latency')+': <b>'+(s.upLatencyMs>=0?s.upLatencyMs+' ms':'—')+'</b><br>'+
t('freeHeap')+': <b>'+Math.round(s.freeHeap/1024)+' KB</b><br>'+
t('lastList')+': <b>'+(s.listUpdated?new Date(s.listUpdated*1000).toLocaleString():'—')+'</b><br>'+
t('ipv6Dns')+': <b>'+(s.ipv6Dns?t('on'):t('off'))+'</b>';
$('log').innerHTML=!s.qlog?'<small>'+t('noLog')+'</small>':
(s.log.length?s.log.map((e,i)=>'<div>'+(e.b?'🚫':'✅')+' '+esc(e.d)+' <small>(.'+e.c+')</small>'+
(e.b?'<button class="small alt" data-allow="'+i+'">'+t('allowThis')+'</button>':'')+
'</div>').join(''):'<small>'+t('noRecords')+'</small>');
document.querySelectorAll('[data-allow]').forEach(btn=>btn.onclick=()=>
allowDomain(lastStatus.log[+btn.dataset.allow].d));
if(s.updateVersion){$('updateBar').hidden=false;
const url=/^https:\/\/github\.com\//.test(s.updateUrl)?s.updateUrl:'#';
$('updateBar').innerHTML='⬆️ '+t('updateAvail')+': <b>v'+esc(s.updateVersion)+'</b> ('+
t('current')+' v'+esc(s.version)+') — <a style="color:#bbf7d0" target="_blank" rel="noopener" href="'+
esc(url)+'">'+t('download')+'</a>'}}
async function refresh(){try{render(await api('/api/status'))}catch(e){}}
async function act(name,body){$('msg').textContent='...';
try{const r=await api('/api/'+name,body);$('msg').textContent=msgOf(r);
await refresh();return r}catch(e){$('msg').textContent=errMsg(e);return null}}
function catMask(){let m=0;for(const bit of[1,2,4,8,16,32])if($('cat'+bit).checked)m|=bit;return m}
async function saveCats(){const r=await act('config',{cats:catMask()});if(r&&r.ok!==false){refresh()}}
async function allowDomain(d){act('allow-domain',{domain:d})}
async function save(){const r=await act('config',{up1:$('up1').value,up2:$('up2').value,doh:$('doh').checked,
dohstrict:$('dohstrict').checked,dohurl:$('dohurl').value,bmode:+$('bmode').value,safes:$('safes').checked,
rebind:$('rebind').checked,qlog:$('qlog').checked,cats:catMask(),
allow:$('allow').value,block:$('block').value,local:$('local').value,blurl:$('blurl').value});
if(r&&r.ok!==false){dirty=false;refresh()}}
async function logout(){try{await api('/api/logout',{})}catch(e){}
dirty=false;lastStatus=null;$('app').hidden=true;$('loginCard').hidden=false;
$('logoutBtn').hidden=true;$('updateBar').hidden=true;$('pass').value='';$('msg').textContent=''}
async function changeAdmin(){const cur=$('curAdminPass').value,nw=$('newAdminPass').value;
if(!cur){$('msg').textContent=t('fillFields');return}
if(nw.length<8){$('msg').textContent=t('passTooShort');return}
if(nw!==$('confirmAdminPass').value){$('msg').textContent=t('passMismatch');return}
$('msg').textContent='...';
try{const r=await api('/api/change-admin',{current:cur,new:nw});
$('msg').textContent=msgOf(r);
if(r.ok!==false){$('curAdminPass').value='';$('newAdminPass').value='';$('confirmAdminPass').value=''}}
catch(e){$('msg').textContent=errMsg(e)}}
async function changeWifi(){const ssid=$('wifiSsid').value.trim();
if(!ssid){$('msg').textContent=t('fillFields');return}
if(!confirm(t('wifiConfirm'))){$('msg').textContent=t('cancelled');return}
$('msg').textContent='...';
try{const r=await api('/api/change-wifi',{ssid:ssid,password:$('wifiPassNew').value});
$('msg').textContent=msgOf(r)}catch(e){$('msg').textContent=errMsg(e)}}
async function selfTest(){$('diagResult').textContent=t('testing');
try{const r=await api('/api/selftest',{lang:lang});$('diagResult').innerHTML=r.lines.map(esc).join('<br>')}
catch(e){$('diagResult').textContent=t('error')}}
async function exportBackup(){try{const r=await api('/api/backup');
const blob=new Blob([JSON.stringify(r,null,2)],{type:'application/json'});
const a=document.createElement('a');a.href=URL.createObjectURL(blob);
a.download='xoads-backup.json';a.click()}catch(e){$('msg').textContent=errMsg(e)}}
function countItems(v,sep){if(!v)return 0;
return String(v).split(sep).map(x=>x.trim()).filter(Boolean).length}
function onOff(v){return v?t('on'):t('off')}
function backupSummary(d){
const cats=[[1,'catAdult'],[2,'catGambling'],[4,'catSocial'],[8,'catStreaming'],
[16,'catGames'],[32,'catMalware']].filter(c=>d.cats&c[0]).map(c=>t(c[1]));
const lines=[t('sumUp')+': '+(d.up1||'—')+', '+(d.up2||'—'),
'DoH: '+onOff(d.doh)+(d.dohstrict?' ('+t('dohStrict')+')':'')+(d.dohurl?' ('+d.dohurl+')':''),
t('sumCats')+': '+(cats.length?cats.join(', '):t('none')),
t('safeSearch')+': '+onOff(d.safes),t('rebind')+': '+onOff(d.rebind!==false),
t('queryLog')+': '+onOff(d.qlog),
t('sumBlockMode')+': '+(+d.bmode===1?'NXDOMAIN':'0.0.0.0'),
t('sumAllow')+': '+countItems(d.allow,',')+' '+t('sumEntries'),
t('sumBlock')+': '+countItems(d.block,',')+' '+t('sumEntries'),
t('sumLocal')+': '+countItems(d.local,';')+' '+t('sumEntries')];
if(d.blurl)lines.push(t('sumListUrl')+': '+d.blurl);
if(d.staticIp)lines.push(t('sumStatic')+': '+d.staticIp+
(d.gateway?' · gateway '+d.gateway:'')+(d.netmask?' · '+d.netmask:''));
return lines.join('\n')}
async function importBackup(){const f=$('bkfile').files[0];
if(!f){$('msg').textContent=t('chooseBackup');return}
let data;try{data=JSON.parse(await f.text())}
catch(e){$('msg').textContent=t('code_backup_invalid');return}
if(!data||typeof data!=='object'||Array.isArray(data)||data.app!=='xoads'){
$('msg').textContent=t('code_backup_invalid');return}
if(!confirm(t('backupSummary')+'\n\n'+backupSummary(data)+'\n\n'+t('backupApplyQ'))){
$('msg').textContent=t('cancelled');return}
try{const r=await api('/api/restore',data);$('msg').textContent=msgOf(r);
if(r.ok!==false){dirty=false;refresh()}}catch(e){$('msg').textContent=errMsg(e)}}
async function uploadList(){const f=$('blfile').files[0];
if(!f){$('msg').textContent=t('chooseList');return}
$('msg').textContent=t('sendingList');const fd=new FormData();fd.append('list',f);
try{const r=await fetch('/api/upload-list',{method:'POST',
headers:{'X-Requested-With':'fetch'},body:fd});const j=await r.json();
$('msg').textContent=msgOf(j);if(j.ok!==false)refresh()}
catch(e){$('msg').textContent=t('listFail')}}
async function ota(){const f=$('fw').files[0];if(!f)return;
$('msg').textContent=t('sendingFw');const fd=new FormData();fd.append('fw',f);
try{const r=await fetch('/api/ota',{method:'POST',
headers:{'X-Requested-With':'fetch'},body:fd});
let j=null;try{j=await r.json()}catch(e){}
$('msg').textContent=j?msgOf(j):(r.ok?t('otaOk'):t('otaFail'))}
catch(e){$('msg').textContent=t('otaFail')}}
setLang(lang);refresh();setInterval(refresh,15000);
</script></main></body></html>)HTML";

static const char kSetupHtml[] PROGMEM = R"HTML(<!doctype html><html lang="pt-BR"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Xô Ads — configuração / setup</title><style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0}
main{max-width:480px;margin:auto;padding:20px}.card{background:#1e293b;border-radius:12px;padding:18px}
input{width:100%;box-sizing:border-box;margin:4px 0 12px;padding:10px;border-radius:8px;
border:1px solid #475569;background:#0f172a;color:#e2e8f0}label{font-size:13px;color:#94a3b8}
button{background:#2563eb;color:#fff;border:0;border-radius:8px;padding:11px 18px;width:100%}
small{color:#94a3b8}.warn{border-left:4px solid #f59e0b;padding:8px 12px}.top{display:flex;justify-content:space-between;align-items:center}
.lang{display:flex;gap:6px}.lang button{background:#334155;padding:6px 8px;line-height:0;width:auto;opacity:.45}
.lang button.on{opacity:1;outline:2px solid #e2e8f0}</style></head><body><main><div class="card">
<div class="top"><h2>🚫 Xô Ads</h2><div class="lang">
<button type="button" id="langPt" onclick="setLang('pt')" title="Português" aria-label="Português"><svg width="30" height="21" viewBox="0 0 30 21"><rect width="30" height="21" fill="#009c3b"/><polygon points="15,2 28,10.5 15,19 2,10.5" fill="#ffdf00"/><circle cx="15" cy="10.5" r="4.2" fill="#002776"/></svg></button>
<button type="button" id="langEn" onclick="setLang('en')" title="English" aria-label="English"><svg width="30" height="21" viewBox="0 0 30 21"><rect width="30" height="21" fill="#fff"/><g fill="#b22234"><rect width="30" height="3"/><rect y="6" width="30" height="3"/><rect y="12" width="30" height="3"/><rect y="18" width="30" height="3"/></g><rect width="13" height="11" fill="#3c3b6e"/><g fill="#fff"><circle cx="3" cy="3" r="1"/><circle cx="7" cy="3" r="1"/><circle cx="11" cy="3" r="1"/><circle cx="5" cy="6" r="1"/><circle cx="9" cy="6" r="1"/><circle cx="3" cy="9" r="1"/><circle cx="7" cy="9" r="1"/><circle cx="11" cy="9" r="1"/></g></svg></button>
</div></div>
<p><small data-i18n="intro"></small></p>
<p class="warn"><small data-i18n="setupWarn"></small></p>
<form method="POST" action="/setup">
<label data-i18n="ssid"></label><input name="ssid" required list="nets"><datalist id="nets">%NETS%</datalist>
<label data-i18n="wifiPass"></label><input name="wpass" type="password">
<label data-i18n="curPass"></label>
<input name="curpass" type="password">
<label data-i18n="adminPass"></label>
<input name="apass" type="password" minlength="8" maxlength="128">
<label data-i18n="adminPass2"></label>
<input name="apass2" type="password" minlength="8" maxlength="128">
<label data-i18n="staticIp"></label>
<input name="sip" placeholder="192.168.1.53">
<label data-i18n="gateway"></label><input name="gw" placeholder="192.168.1.1">
<button data-i18n="saveReboot"></button></form>
<p><small data-i18n="after"></small></p>
<p><small>⏱ <span id="apLeft">%APLEFT%</span> <span data-i18n="apCloses"></span></small></p>
</div></main><script>
const I18N={pt:{intro:'Conecte o aparelho ao seu Wi-Fi de 2,4 GHz (ESP32 não usa 5 GHz) e crie a senha de administrador.',
ssid:'Nome da rede (SSID)',wifiPass:'Senha do Wi-Fi',curPass:'Senha de administrador atual (só na recuperação de Wi-Fi; deixe vazia na primeira configuração)',adminPass:'Nova senha de administrador (mín. 8; acentos ok; na recuperação, vazia mantém a atual)',adminPass2:'Confirmar nova senha',apCloses:'min até esta rede de configuração fechar (reabre com toque curto no botão BOOT ou ciclo de energia)',
staticIp:'IP fixo (opcional; deixe vazio e reserve no roteador — recomendado)',
gateway:'Gateway (só se usar IP fixo)',saveReboot:'Salvar e reiniciar',
setupWarn:'⚠️ Esta página é HTTP (sem criptografia) na rede de configuração, cuja senha é pública e conhecida. Configure logo, perto do aparelho, e não compartilhe a senha de administrador que criar. Uma placa virgem só aceita esta configuração inicial.',
after:'Depois, aponte o DNS do roteador para o IP deste aparelho e acesse http://xoads.local.'},
en:{intro:'Connect the device to your 2.4 GHz Wi-Fi (ESP32 does not use 5 GHz) and create the admin password.',
ssid:'Network name (SSID)',wifiPass:'Wi-Fi password',curPass:'Current admin password (Wi-Fi recovery only; leave empty on first setup)',adminPass:'New admin password (8+; accents ok; on recovery, empty keeps the current one)',adminPass2:'Confirm new password',apCloses:'min until this setup network closes (reopens with a short BOOT press or power cycle)',
staticIp:'Static IP (optional; leave empty and reserve it on the router — recommended)',
gateway:'Gateway (only with a static IP)',saveReboot:'Save and reboot',
setupWarn:'⚠️ This page is HTTP (unencrypted) on the setup network, whose password is public and well known. Set it up promptly, close to the device, and do not share the admin password you create. A blank board only accepts this initial setup.',
after:'Then point your router DNS to this device IP and open http://xoads.local.'}};
let lang=localStorage.getItem('xoads-lang')||'pt';
function setLang(l){lang=l;localStorage.setItem('xoads-lang',l);
document.documentElement.lang=l=='pt'?'pt-BR':'en';
document.querySelectorAll('[data-i18n]').forEach(e=>e.textContent=I18N[l][e.dataset.i18n]);
document.getElementById('langPt').className=l=='pt'?'on':'';
document.getElementById('langEn').className=l=='en'?'on':''}
setLang(lang);
</script></body></html>)HTML";
