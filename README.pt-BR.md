# 🚫 Xô Ads — bloqueador de anúncios da casa inteira num ESP32

[🇺🇸 English](README.md) | 🇧🇷 Português

O Xô Ads é um servidor DNS (sinkhole) que roda numa plaquinha ESP32
barata: todo aparelho da rede pergunta os domínios pra ele; domínio de
anúncio/rastreador recebe resposta vazia (`0.0.0.0`) e o anúncio nunca
carrega. O resto é resolvido normalmente via upstream (Quad9/Cloudflare
por padrão, DNS-over-HTTPS opcional).

Escrito do zero.

> ⚠️ **Pré-release v1.1.3 (r27) — instalador religado em 24/12/2026
> para o teste do zero pelo site; não grave a v1.1.1 nem a v1.1.2.**
> Nessas versões o painel/setup nunca carrega (bug crítico
> `availableForWrite()` sempre zero). Em 23/12/2026 o smoke em placa
> real (ESP32-C3 Super Mini) aprovou setup/painel/login, lista de
> 69.703 domínios, bloqueio, categorias, SafeSearch e OTA; as
> no teste do zero de 24/12 a r14 instalou/configurou mas a lista completa falhou ao baixar (só semente); r23/r24 depois baixaram sozinhas do seed-only na bancada, mas a atualização manual com a lista ativa ainda falhou por memória do TLS até a r26, que passou na bancada em 26/12/2026 (automático e manual, 69.703 domínios); a r27 só move o interruptor SafeSearch + YouTube restrito para o cartão de categorias e ainda não
> foi retestada em placa e a ESP32 clássica nunca foi testada em
> hardware. Ainda não há release/tag da v1.1.3. Instale pelo site:
> https://itsnotnilo.github.io/XoAds/ — a lista padrão baixa sozinha
> de https://itsnotnilo.github.io/XoAds/blocklist.bin (phone-home
> divulgado; limpe a URL no painel para desligar). Já gravou
> v1.1.1/v1.1.2? Recuperação é regravar pelo site/USB.
>
> **A v1.1.2** corrige achados de uma auditoria externa independente:
> validação exata do host em Origin/Referer no formulário de
> configuração (domínio parecido, tipo `xoads.local.atacante.exemplo`,
> não passa mais), upload nunca encaminhando bytes além do
> Content-Length declarado e avisos de compilação dos testes (testes
> de host agora rodam com avisos tratados como erro).
>
> **v1.1.3 (candidata em pré-release no site, sem release/tag)** corrige uma
> segunda auditoria externa: uploads do painel (OTA/blocklist) são
> gravados direto pelo proxy HTTP em vez de transmitidos ao servidor
> web interno (que travava na thread compartilhada), o prazo da pausa
> zera ao expirar (a virada do millis() podia desligar a proteção
> sozinha depois de ~24,8 dias), respostas SafeSearch levam CNAME +
> endereço, o DNS da própria placa é fixado sem congelar o lease
> DHCP, e casos de borda de cache/DoH/TCP/aviso de versão/failover
> foram endurecidos. O DNS reentrante agora usa buffers separados por
> nível, e o download automático da blocklist não se sobrepõe mais a
> um envio manual. A configuração é gravada em dupla (cópia XCFG1
> legível pela v1.1.2 + XCFG2 com CRC), então rollback/downgrade
> nunca ressuscita placa virgem com AP de setup aberto; o rollback
> de OTA está realmente armado (verifyRollbackLater), com o app se
> marcando válido só depois de um minuto saudável. Buscas HTTPS
> (DoH/blocklist/aviso de versão) usam cliente manual com tetos de
> stall por fase e decodificação chunked, então servidor que
> para de progredir trava cada fase no máximo pelo teto dela
> (escrita com progresso lento reseta a janela de stall; teste
> em placa pendente; nenhuma garantia dura de relógio é
> prometida).
> Uma rodada posterior de revisão (r6, ainda não publicada)
> endureceu a mesma candidata: downloads longos rodam numa task
> separada com tetos por fase (connect/handshake/escrita) e backoff
> de falha persistido (host que some no buraco negro não entra mais
> em loop de panic/reboot), a cura de configuração nunca sobrescreve
> edição feita em rollback, registro local que sequestra TLD
> (`*.com=...`) é recusado, a reserva de consultas em voo não é
> consumida por IPs falsificados em rotação, resposta upstream
> grande demais recebe TC imediato, dois SERVFAIL de upstream
> respondem na hora, o painel manda headers anti-frame, e imagem
> que sobe sem Wi-Fi se marca válida depois de 5 minutos saudável
> em vez de fazer rollback no próximo reboot. Uma rodada curta
> posterior (r7, ainda não publicada) tirou a resolução de nome do
> caminho da consulta DoH (endpoint resolvido em segundo plano,
> invalidado em falha de conexão/handshake, orçamento inline de
> stall de 1,5 s), fez downloads longos poderem ser abandonados em vez de
> congelar o painel pra sempre, adicionou NXDOMAIN nos canários
> de DNS criptografado (abaixo) e remove Authorization em troca
> de porta no redirect do construtor de lista. Uma rodada
> curta (r8, ainda não publicada) seta o timeout de stall de
> escrita TLS que o orçamento sempre assumiu, faz a pré-renovação
> do endpoint DoH respeitar o backoff de falha, invalida o
> endpoint cacheado também em falha de handshake e serve a zona
> DDR `resolver.arpa` localmente (abaixo). Uma rodada curta a
> mais (r9, ainda não publicada) particiona o cache DNS e a
> coalescência de consultas também por RD, além de CD/DO, e torna
> a contenção do DoH do SafeSearch por chamada em vez de global
> do processo. Uma rodada curta seguinte (r10, ainda não
> publicada) re-orça o teto do handshake HTTPS depois do
> connect pelo tempo restante real (connect rápido não pune
> mais handshake lento, e orçamento zerado não invalida o
> endpoint DoH cacheado), grava o negativo do SafeSearch quando
> DoH contended e fallback TCP falham juntos e endurece as
> ferramentas de teste de host/gzip.
> Uma rodada curta seguinte (r10.1, ainda não publicada) mantém o
> fallback TCP puro do SafeSearch com o DoH desligado mesmo se
> sobrar a flag estrita ligada (estrito só suprime o TCP com o
> DoH realmente ligado), fixa o scaling dos tetos de fase HTTPS
> nos limiares e reescreve o checklist de smoke em placa como
> pré-condição/ação/esperado — inclusive que durante download em
> worker o DNS segue servido enquanto o painel espera (limitado
> por deadline + graça), não que o painel responde o tempo todo.
> Uma rodada seguinte (r11, ainda não publicada) corrige um bug
> crítico do proxy que uma auditoria externa achou na candidata
> — o relay de resposta era gated por availableForWrite(), que
> o NetworkClient deste core sempre retorna 0, então
> painel/login/setup nunca recebiam resposta; a mesma linha está
> nas publicadas v1.1.1/v1.1.2, com o painel/setup quebrado do
> mesmo jeito. O relay agora envia sem bloquear, com
> backpressure, páginas grandes são escritas em fatias que
> drenam o proxy entre elas, consulta aninhada enquanto outra
> espera o DoH é deferida (UDP) ou recebe SERVFAIL (TCP) em vez
> de vazar pra upstream puro no modo não-estrito, e resposta
> DoH chunked grande demais mantém o sinal TC.
>
> **Estado da candidata:** o texto abaixo descreve a v1.1.3
> (r27), **pré-release instalável pelo site desde 24/12/2026,
> ainda sem release/tag**; o smoke de 23/12/2026 aprovou o núcleo
> em placa real (ESP32-C3 Super Mini), o download automático e o manual passaram na bancada da r26 em 26/12/2026, mas a r27 ainda não foi retestada em placa e o roteador para a casa toda ainda não foi apontado. **A v1.1.1/v1.1.2 não devem ser gravadas**
> (bug crítico do painel/setup acima).
>
> 🌐 **Site (instalador, pré-release):** https://itsnotnilo.github.io/XoAds/

## O que ele faz melhor

- **OTA pela web** com partições duplas A/B — sem cabo USB depois da
  primeira gravação. O OTA exige login + header CSRF, recusa downgrade
  e imagem inválida, e imagem que entra em panic-loop faz rollback (o
  app se marca válido depois de 60 segundos saudável com Wi-Fi, ou
  depois de 5 minutos saudável sem Wi-Fi — ex. roteador desligado
  depois do OTA — pra uma imagem boa não sofrer rollback no próximo
  reboot; desligue/ligue dentro dessa janela pra forçar o rollback
  de uma imagem com Wi-Fi quebrado, ou corrija pelo AP de recovery). Não há
  assinatura criptográfica: quem tem a senha de administrador instala
  firmware, então proteja essa senha. **Nota da v1.1.1:** a tabela de
  partições mudou na v1.1.1 (o espaço morto do coredump foi pros
  slots do app, porque a imagem da C3 tinha estourado o slot),
  então cruzar essa fronteira exige **regravar uma vez por USB** —
  OTA não move partição — e essa regravação **apaga o Wi-Fi, a
  senha de administrador e a blocklist** (exporte um backup das
  configurações antes, se quiser — ele não contém senhas). Não
  grave a v1.1.1/v1.1.2 em si (bug crítico do painel acima);
  placas na v1.1.0 ou anterior regravam pela v1.1.3 no site.
- **Blocklist com slots A/B**: o arquivo binário é validado (magic +
  CRC32 + ordenação) antes de ativar, então queda de energia no meio da
  atualização não corrompe a lista ativa. A lista nova é escrita no slot
  inativo (nunca uma terceira cópia temporária) e o slot antigo é
  apagado depois da troca, então atualizações repetidas sempre cabem na
  flash. Na primeira configuração a placa **baixa a lista completa
  sozinha** da URL padrão
  (`https://itsnotnilo.github.io/XoAds/blocklist.bin`, publicada
  junto com a versão testada) assim que conecta no Wi-Fi com
  relógio válido — nenhum upload manual no caminho; enquanto ela
  não chega, só a lista-semente bloqueia e o painel avisa.
  **Isso é um phone-home por padrão**: a placa faz HTTPS pro
  GitHub Pages na primeira configuração e depois semanalmente
  (só sobre lista que veio de download; lista enviada à mão
  nunca é sobrescrita sozinha). Pra desligar, limpe a **URL da
  blocklist** no painel — a escolha é permanente. Falhas
  repetidas entram em backoff persistido (primeira lista: 5 min
  dobrando até 1 h; semanal: 1 h até 24 h) que reboot não zera.
  Se um download morrer por falta de memória pro TLS, a placa
  reinicia **uma vez** e tenta de novo logo após ligar, com a
  memória limpa (o DNS pausa ~1 min; a lista atual continua
  ativa; o painel avisa antes da atualização manual).
- **Detecção de CNAME cloaking**: rastreador escondido atrás de CNAME de
  primeira parte é pego inspecionando a resposta.
- **DNS-over-TCP** na porta 53, para respostas grandes/truncadas.
- **Cache** de 32 respostas completas com envelhecimento de TTL e cache
  negativo; 32 consultas simultâneas em voo (teto por cliente 12–16 conforme histórico/carga, medido em placa),
  consultas idênticas agrupadas), retry no upstream secundário
  em 900 ms e SERVFAIL em 2,8 s — o cliente nunca fica pendurado.
- **Seletores de categoria** (todos desligados por padrão): 🔞 adulto,
  🎰 apostas (incluindo bets brasileiras), 📱 redes sociais, 🎬 streaming,
  🎮 jogos online e 🦠 malware/phishing reforçado. São listas curadas dos
  domínios mais conhecidos de cada categoria (438 entradas, 433 efetivas) —
  cobertura forte, **não total**: só a lista adulta completa tem dezenas
  de milhares de domínios e não cabe num ESP32. Adulto também força
  SafeSearch e YouTube restrito — e só os hosts reais de busca/vídeo são
  reescritos, nunca Gmail/Drive. A lista de malware não bloqueia TLDs
  inteiros nem sites de pesquisa de segurança. A lista "permitir
  sempre" vence bloqueio/categorias, mas **não** vence o SafeSearch.
  Efeitos colaterais: 📱 Social derruba WhatsApp, Telegram e Discord;
  🎮 Jogos derruba Steam, Epic, Ubisoft e Riot.
- **Segurança**: login de administrador, proteção CSRF,
  rate-limit por cliente, guarda anti-spoofing de upstream, cookie
  `SameSite=Strict`, **TLS validado** no DoH, na checagem de versão e no
  download da blocklist (CAs raiz fixadas: DigiCert G3/G2, ISRG X1, GTS R1,
  GlobalSign R3 e Sectigo R46 — CA desconhecida é recusada, sem fallback
  de TLS inseguro) e **proteção contra DNS rebinding** (resposta pública
  apontando pra IP privado é bloqueada, inclusive hints SVCB/HTTPS;
  só registro local exato e item exato da lista de permitir são
  exceção). A sessão expira, tem botão de sair, e dá pra trocar as
  senhas de administrador e do Wi-Fi pelo painel. SSID e
  senhas de Wi-Fi/administrador com acento em UTF-8 (ex. `ç`, `ã`,
  `é`) funcionam. Toda resposta do painel/API leva headers
  anti-frame (`X-Frame-Options: DENY`, CSP
  `frame-ancestors 'none'`), então o painel não pode ser embutido
  num frame. Placa virgem expõe
  **só o formulário de configuração** (API, OTA e reset ficam
  travados até a senha existir, e o AP de setup fecha em 30 min). O
  painel é **HTTP puro na sua rede local** — as senhas trafegam em
  claro localmente, então nunca faça port-forward dele pra internet.
  A senha do Wi-Fi fica na NVS sem criptografia de flash (quem tiver
  acesso físico/à flash lê), e a senha do AP de setup/recovery é
  pública: enquanto esse AP estiver aberto (janelas de 30 min; o
  recovery reabre em ciclo de 10 min com o Wi-Fi fora), um vizinho no
  alcance que capture o handshake WPA2 pode ler o tráfego de
  configuração — configure logo e perto da placa. DNS/painel só
  atendem a sua sub-rede (mais a sub-rede do AP de setup), não todo o
  RFC1918. Registros locais só aceitam nomes internos (`.lan`,
  `.local`, nome único...): nome público apontando pra IP da LAN é
  recusado, inclusive via importação de backup, e curinga que
  sequestra TLD/sufixo (`*.com=...`, `*.lan=...`) também — use
  `*.lab.lan=...` ou nome exato tipo `nas.lan=...`.
- **DNS-over-HTTPS (opcional)**: se o DoH
  falhar, as consultas caem pra UDP comum pra casa continuar online
  — mas esse fallback **não é criptografado**, então as consultas
  podem vazar em claro. Contenção momentânea não vaza (candidata
  v1.1.3): consulta que chega enquanto outra espera o DoH espera
  numa fila curta (UDP) ou recebe SERVFAIL pra repetir (TCP),
  nos dois modos. Se privacidade importa mais que
  disponibilidade, ative **"DoH estrito (sem fallback)"** no painel:
  aí uma falha do DoH não cai pra UDP comum. **Bootstrap
  (candidata v1.1.3):** o nome do host DoH (ex. `dns.quad9.net`)
  é resolvido com DNS comum pelos upstreams configurados (o DNS
  da própria placa é fixado neles) por uma task em segundo plano,
  guardado por 10 minutos, renovado antes de expirar
  (respeitando backoff de falha de 30 s) e invalidado se a
  conexão ou o handshake nele falhar; a placa conecta pelo IP
  mantendo o
  nome do host pra SNI/validação do certificado. Esse nome do
  provedor — e, nas outras buscas HTTPS, o host da blocklist e
  `api.github.com` — fica visível em claro pro upstream; suas
  consultas vão dentro do TLS. URL DoH com IP literal não precisa
  de bootstrap. Até a primeira resolução em segundo plano
  terminar, o modo estrito responde SERVFAIL e o não-estrito cai
  pra UDP.
- **Painel bilíngue** (seletor PT/EN, português por padrão, dashboard
  vermelho/preto: cartões no PC, lista no celular) com estado da
  proteção, contadores reais, gráfico de linhas das últimas 24 h
  (buckets horários persistidos no NVS junto das estatísticas — um
  crash perde no máximo a hora parcial atual), últimos bloqueios
  (exige o registro de consultas opt-in), "liberar este domínio" em
  1 clique, diagnóstico com autoteste (sinal do Wi-Fi, latência do
  upstream, heap, última atualização da lista), backup das
  configurações em JSON (sem senhas) e aviso de versão nova das
  releases do GitHub (nunca atualiza sozinho).
- **Observabilidade**: painel de estatísticas, `/healthz`, `/metrics`
  (Prometheus, exige login) e log de consultas recentes **desligado
  por padrão** (privacidade).
- **Testes de host** do parser DNS/hash/CRC (`tests/host_test.cpp`).

Deixado de fora de propósito, pra manter o firmware enxuto: catálogo de
60+ listas, controle parental por aparelho, descoberta de aparelhos na LAN e
DoH como padrão (upstream UDP tem latência muito menor num ESP32; DoH é
opção no painel). SafeSearch e YouTube restrito estão incluídos como
interruptor simples.

## O que bloqueia — e o que não bloqueia

✅ Anúncios e rastreadores em sites, apps, Smart TVs e jogos mobile.

❌ **Anúncio do YouTube, Instagram e Facebook não some**: ele vem do
mesmo domínio do conteúdo. Isso vale pra qualquer bloqueador DNS,
Pi-hole incluso. Pra isso, bloqueador no navegador.

Outras limitações honestas:

- App com DNS criptografado embutido (DoH próprio, "DNS privado" do
  Android) **foge** do filtro. Desative o DNS privado nos aparelhos ou
  bloqueie no roteador. A candidata v1.1.3 responde os nomes
  canário padrão (`mask.icloud.com`, `mask-h2.icloud.com`,
  `use-application-dns.net` — o canário DoH do Firefox) com
  NXDOMAIN sempre que o DNS de filtragem responde — pausado ou
  com proteção desligada inclusive, qualquer qtype, só classe IN
  (outras classes recebem REFUSED) — pra Apple Private Relay e
  DoH do Firefox receberem o sinal de não fugir; essa
  sinalização não para resolvedor criptografado fixo no app. O AP
  cativo de setup/recuperação não é o DNS de filtragem: cliente
  ligado nele recebe a resposta curinga do captive, canário
  inclusive. A candidata também serve a zona `resolver.arpa`
  localmente (DDR, RFC 9462): ela não designa resolvedor
  criptografado nenhum, então `resolver.arpa` e
  `_dns.resolver.arpa` recebem NODATA e outros nomes sob a zona
  recebem NXDOMAIN, em vez de
  vazar pro upstream.
- **Sem DNS em IPv6 nesta versão.** Numa rede dual-stack que anuncia
  servidor DNS IPv6 (RDNSS/DHCPv6), os aparelhos podem fugir do
  filtro sem sintoma — é um bypass conhecido, não um bug que dê pra
  desligar na placa. Mitigue no roteador, nesta ordem: (1) desligue
  o anúncio de DNS IPv6 (RDNSS / opção DNS do DHCPv6) mantendo o
  IPv6, pra os aparelhos aprenderem só o DNS IPv4 (a placa);
  (2) se o roteador não separa as duas coisas, desative o IPv6 da
  LAN inteiro; (3) se precisar manter um DNS IPv6, aponte ele pra um
  resolvedor com filtro que você controle — a placa não responde em
  IPv6. Depois confira num aparelho se a lista de servidores DNS
  tem só o IPv4 da placa; se ainda houver um DNS IPv6 listado,
  parte do tráfego está fugindo do filtro.
- Se a plaquinha desligar/travar e ela for o **único** DNS configurado,
  a casa fica sem resolver nomes ("sem internet") até ela voltar. O
  watchdog reinicia em ~30 s se algo travar, e dá pra configurar um
  **DNS secundário** opcional no roteador como reserva — veja
  [DNS primário x secundário](#dns-primário-x-secundário) e o
  compromisso envolvido antes de decidir.
- Wi-Fi só **2,4 GHz** (limite do ESP32). Consumo ~0,5 W.

## Hardware

Qualquer placa ESP32 clássica ou ESP32-C3 com Wi-Fi e **4 MB de flash**
(ESP32-C3 Super Mini recomendada; ESP32 clássica DevKit também serve).
ESP32-S3 **não é suportada** (nunca testada; sem ambiente de build).
Não serve: ESP8266, ESP32-H2 (sem Wi-Fi), módulos de 2 MB.
É preciso um cabo USB **de dados** pra primeira gravação.

## Instalar sem compilar (pré-release)

⚠️ **Pré-release v1.1.3 (r27) em teste do zero.** Abra
https://itsnotnilo.github.io/XoAds/ no Chrome/Edge do computador,
plugue a plaquinha com cabo USB de dados e clique em "Instalar
pelo navegador". O smoke de 23/12/2026 aprovou
setup/painel/bloqueio/OTA numa ESP32-C3 Super Mini, mas as
correções pós-smoke ainda não foram retestadas em placa e a
clássica nunca foi testada em hardware — trate como pré-release.
**Não grave a v1.1.1/v1.1.2** (bug crítico do painel). Já gravou
uma delas? Regrave pelo site/USB; OTA não resolve, porque o
painel nunca carrega.

## Primeira configuração

1. Ligue a plaquinha numa fonte USB. Ela cria a rede Wi-Fi
   **`XoAds-Setup`** (senha `xoads-setup`).
2. Conecte nela e abra **http://192.168.4.1** (desligue os dados móveis
   se a página não abrir). Escolha seu Wi-Fi de 2,4 GHz, crie a senha de
   administrador (8+ caracteres) e salve. (O SSID e as
   senhas de Wi-Fi/administrador podem ter acento em UTF-8.) Os
   campos opcionais de IP fixo/gateway podem ficar vazios — reservar o IP no roteador
   (próximo passo) é o caminho recomendado. Ela reinicia e entra na
   sua rede.
3. Descubra o IP dela (lista de clientes do roteador, ou
   `http://xoads.local`) e **reserve esse IP no roteador** (DHCP
   reservation) pra ele nunca mudar. Sem reserva, um reboot do roteador
   pode dar outro IP e quebrar o DNS da casa.

## Apontar a casa pro Xô Ads

**Roteador (recomendado, cobre tudo):** coloque o IP da plaquinha como
**DNS primário** nas configurações de DHCP do roteador, pra todos os
aparelhos pegarem automaticamente. Colocar ou não um DNS secundário é
escolha sua — leia o compromisso abaixo antes.

### DNS primário x secundário

- **DNS primário = IP da plaquinha.** É ele que faz o bloqueio.
- **DNS secundário (opcional) = um resolvedor público**, ex. Quad9
  `9.9.9.9` ou Cloudflare `1.1.1.1`. Ele é a rede de segurança: se a
  plaquinha desligar ou travar, os aparelhos caem pra ele e a casa
  continua online. Sem ele, plaquinha morta = ninguém resolve nome, e a
  casa parece estar "sem internet" até ela voltar.
- **O compromisso honesto:** alguns aparelhos e sistemas não tratam o
  secundário como "só quando o primário cai" — podem consultar ele mesmo
  com a plaquinha no ar, e aí parte dos anúncios vaza. **Quer bloqueio
  máximo?** Deixe o secundário vazio (ou repita o IP da plaquinha).
  **Quer nunca ficar sem internet por causa da plaquinha?** Coloque o
  secundário e aceite algum vazamento.

Passo a passo (os nomes dos campos variam um pouco por roteador, mas o
caminho genérico é este):

1. Abra a página do roteador (geralmente `192.168.1.1` ou
   `192.168.0.1`) e faça login.
2. Ache a seção **LAN / DHCP** (às vezes dentro de *Rede* ou
   *Avançado*).
3. **Reserve um IP fixo pra plaquinha** (reserva DHCP pelo endereço
   MAC) pra o IP dela nunca mudar — a configuração de DNS aponta pra
   esse IP.
4. Nos campos de DNS — geralmente **DNS primário / DNS secundário** ou
   **DNS 1 / DNS 2** — coloque primário = IP da plaquinha, e secundário
   = vazio (bloqueio máximo) ou `9.9.9.9` / `1.1.1.1` (reserva).
5. Salve. Depois renove a conexão de cada aparelho (desligue e ligue o
   Wi-Fi, ou reinicie o aparelho) pra ele pegar o DNS novo.
6. Abra o painel do Xô Ads (`http://xoads.local`) e confira se as
   consultas estão chegando e sendo bloqueadas — é assim que você sabe
   que os aparelhos estão usando ele de verdade.

Se o roteador da operadora travar essa opção, configure por aparelho:

- **Windows:** Configurações → Rede e internet → Wi-Fi → Propriedades →
  Atribuição de servidor DNS → Manual → IPv4 → DNS preferencial = IP da
  plaquinha. No Chrome/Edge, deixe "Usar DNS seguro" no padrão do sistema.
- **Android:** Wi-Fi → engrenagem da rede → Avançado → IP estático →
  DNS 1 = IP da plaquinha; e em **DNS privado** escolha **Desativado**.
- **iPhone:** Wi-Fi → (i) → Configurar DNS → Manual → só o IP da
  plaquinha.
- **Smart TV:** Rede → Configurações de IP → DNS manual = IP da
  plaquinha.

Teste rápido: `nslookup doubleclick.net <IP-da-plaquinha>` deve responder
`0.0.0.0`; `nslookup example.com <IP-da-plaquinha>` resolve normal.

## Blocklist

O firmware vem só com uma lista-semente enxugada dos piores
rastreadores (Xiaomi/MIUI e Sentry não são bloqueados
inteiros) — a lista completa **não** vai dentro do firmware.
A semente fica **sempre ativa**, mesmo depois que a lista completa
carrega: um arquivo de lista sem a semente não desliga a proteção
embutida em silêncio; só a lista de permissões do painel (ou a
pausa) abre exceção pra um domínio da semente.
Pra alias CNAME camuflado, a exceção da lista de permissões é só
pelo nome exato (anti-camuflagem): permita o alvo do alias, não
o domínio pai dele.
Na primeira configuração a placa baixa a lista completa
(OISD small, ~69,7 mil domínios) sozinha da URL padrão
`https://itsnotnilo.github.io/XoAds/blocklist.bin` (phone-home
divulgado acima; limpe a URL no painel pra desligar e usar só
upload manual). Esse arquivo está publicado no site desde
24/12/2026 (69.703 domínios, seed verificada). Para gerar uma
nova no PC:

```bash
python3 tools/build_blocklist.py -o blocklist.bin https://small.oisd.nl/
```

A OISD small (~69 mil domínios) cabe nos slots A/B de uma flash de 4 MB
(limite de 72 mil). Listas maiores (AdGuard DNS Filter ~207 mil, HaGeZi
Multi ~202 mil) estouram esse limite: o builder poda subdomínios
redundantes e, se ainda passar, mantém os domínios mais gerais — mas uma
lista curada do tamanho certo bloqueia melhor que uma gigante truncada.
O limite de 72 mil é **do firmware**: placa de 8 MB não aumenta.
Envie o arquivo gerado pelo painel ou hospede numa **URL HTTPS
pública com CA conhecida** (GitHub raw do seu fork funciona; `http://`
e HTTPS com certificado próprio, ex. NAS, são **recusados** — use o
upload pelo painel nesses casos), cole a URL no painel (**URL da blocklist**) e clique em **Atualizar
blocklist agora**. Com a URL salva, uma lista que veio de download
se atualiza sozinha uma vez por semana (sem precisar de 6 horas contínuas ligada; falhas
repetidas entram em backoff persistido e crescente que reboot
não zera).
Formatos aceitos pelo builder: hosts, AdGuard (`||dominio^`) e
lista simples de domínios; `--allow dominio` exclui falsos positivos.

> Nota de integridade: o download HTTPS valida o certificado TLS contra
> CAs raiz fixadas, além do CRC32 + validação de formato/ordenação antes
> de ativar; a lista antiga é mantida se algo falhar, e host com CA
> desconhecida é recusado.

## Painel web (`http://xoads.local`)

Bilíngue (seletor PT/EN, português por padrão): estado da proteção
com contagem real da pausa, estatísticas acumuladas, gráfico de
linhas consultas/bloqueadas das últimas 24 h (buckets horários reais
persistidos no NVS; antes do NTP sincronizar o painel avisa em vez
de desenhar dado inventado), últimos bloqueios, atualizar lista no
topo, pausar/retomar (5/30 min), seletores de categoria, Rede
recolhida (IP, sinal do Wi-Fi, latência, aviso de bypass
IPv6/Private DNS) e Avançado recolhido: upstreams, DoH
opcional com TLS validado (fallback pra UDP comum se o DoH falhar —
as consultas podem vazar em claro — ou "DoH estrito (sem
fallback)"), modo de bloqueio (IP nulo ou NXDOMAIN),
SafeSearch/YouTube restrito, interruptor anti-rebinding, listas
permitir/bloquear sempre, registros locais (`nas.lan=192.168.1.10`,
`*.lab.lan=...`), consultas recentes (opt-in) com liberar em 1 clique,
diagnóstico com autoteste, backup das configurações (JSON, sem
senhas; a importação mostra um resumo e é validada com rigor — um
backup/config antigo com upstream privado, URL com
credencial ou fragmento, listas muito longas ou registro local
público pode ser recusado, com mensagem indicando o campo a
corrigir), aviso de
versão nova (enxerga pré-releases), OTA, sair, troca de senha de
administrador/Wi-Fi, reiniciar e reset de fábrica. Segurar o botão
**BOOT por 5 s** (depois de 15 s ligada) também reseta tudo. Se o
Wi-Fi cair, ela continua tentando pra sempre — roteador lento depois
de apagão não deixa mais a casa sem DNS — e depois de ~45 s também
reabre a rede `XoAds-Setup` pra você corrigir
sem resetar (esse AP de recuperação fecha de novo após um
timeout e reabre com um ciclo de energia ou pelo botão) — numa placa
já configurada esse formulário de recuperação
exige a senha de administrador atual, e o painel/API continuam travados
até o login (a senha pública do AP não libera nada). Pausar (5/30 min)
pausa tudo junto: bloqueio, categorias, SafeSearch e proteção contra
rebinding.

## Perguntas frequentes

**Atrapalha jogos online ou downloads?**
Não. O Xô Ads só responde qual é o endereço dos sites — ele não carrega
teu tráfego. Ping, partida e velocidade de download ficam intocados. O
DNS só entra na abertura do jogo e no login. Única exceção: se você
ligar a categoria 🎮 **Jogos** no painel, ela bloqueia plataformas e
jogos online de propósito — é pra quem quer travar jogo na rede, não um
efeito colateral.

**E se a plaquinha cair?**
Se travar, o watchdog reinicia ela em ~30 s. Se ela ficar fora (queda de
energia, tomada desligada) e for o único DNS configurado, a resolução
de nomes falha na casa inteira e tudo parece offline. Configurar um DNS
secundário opcional (`9.9.9.9` ou `1.1.1.1`) no roteador mantém a casa
online nesse caso, ao custo de alguns anúncios poderem vazar por ele no
uso normal — veja [DNS primário x secundário](#dns-primário-x-secundário).
De qualquer forma, use uma fonte USB decente.

**Como atualizo?**
Não atualize para a v1.1.1/v1.1.2: essas versões têm o bug
crítico do painel/setup (o painel nunca carrega, então nem OTA
existe). A v1.1.3 (r27) está em pré-release no site; placas na
v1.1.0 ou anterior vão
precisar regravar uma vez por USB (OTA não move partição), o que
apaga o Wi-Fi, a senha de administrador e a blocklist — exporte
um backup das configurações antes, configure a plaquinha de novo
e a lista completa baixa sozinha de novo (ou reenvie à mão, se desligou o download). Se a importação do backup for
recusada pela validação mais rígida, a mensagem indica o campo a
corrigir.

**Precisa de um PC ligado o tempo todo?**
Não. Só a plaquinha numa fonte USB, ~0,5 W.

## Compilar do código-fonte

Com [PlatformIO](https://platformio.org/install) instalado:

```bash
pio run -e esp32dev -t upload      # ESP32 clássica (DevKit v1)
pio run -e esp32-c3 -t upload      # ESP32-C3
pio device monitor                 # log serial (115200)
```

Depois da primeira gravação, atualizações são pelo painel web (OTA):
`pio run -e esp32dev` gera `.pio/build/esp32dev/firmware.bin`;
envie como está (a versão é lida de dentro da imagem — o OTA recusa
downgrade, imagem factory e arquivo ilegível) e envie em **Sistema → Atualizar
firmware**. O build falha se a imagem passar do slot OTA. A
plataforma do PlatformIO é fixada (`espressif32@9.0.0`) pra todo
mundo compilar com as mesmas versões de framework/toolchain, e as
duas placas compilam por padrão. Os builds **não são reproduzíveis
bit a bit**: a imagem embute a data/hora da compilação e os caminhos
da toolchain, então dois builds do mesmo código em horários
diferentes (ou com a toolchain instalada em outro lugar) geram
bytes diferentes — confira uma release pelo SHA-256 publicado, não
recompilando e comparando hash.

Testes de host (lógica DNS + ferramentas Python, sem placa):

```bash
tools/run_host_tests.sh                          # -Wall -Wextra -Wpedantic -Werror
python3 -m unittest discover -s tests -p 'test_*.py'
```

## Estrutura do projeto

```
platformio.ini / partitions.csv   build + layout de flash com OTA A/B
src/main.cpp                      proxy DNS, cache, painel, portal, OTA
src/blocklist.{h,cpp}             Bloom filter + busca binária em LittleFS
src/dnsutil.h                     parser/hash/CRC puros (testáveis no host)
src/logic.h                       categorias, anti-rebinding, validações
src/certs.h                       CAs raiz fixadas p/ TLS validado
src/webui.h                       painel e portal cativo (sem assets externos)
src/config.h                      padrões e constantes
tools/build_blocklist.py          gera o blocklist.bin das listas públicas
tools/make_factory_bins.py        imagens factory + SHA256SUMS (transacional)
tools/check_firmware_size.py      gate de tamanho do slot OTA (hook do build)
tools/gzip_webui.py               bloco gzip do painel (--check amarrado aos testes)
tools/run_host_tests.sh           testes C++ de host (-Werror) + check do gzip
tests/host_test.cpp               testes de host (lógica C++)
tests/test_*.py                   testes de host (ferramentas Python)
```

## Licença

MIT — veja [LICENSE](LICENSE). Use, modifique, venda: só mantenha o aviso de copyright.

> Nota (r27): durante fetch HTTPS longo (download da lista/update check) o DoH estrito responde SERVFAIL em vez de abrir segunda sessão TLS (heap); recupera logo depois. Host conhecido tenta só raízes do provedor; rotação de CA fora da lista exige firmware novo.
