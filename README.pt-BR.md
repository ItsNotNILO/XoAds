# 🚫 Xô Ads — bloqueador de anúncios da casa inteira num ESP32

[🇺🇸 English](README.md) | 🇧🇷 Português

O Xô Ads é um servidor DNS (sinkhole) que roda numa plaquinha ESP32
barata: todo aparelho da rede pergunta os domínios pra ele; domínio de
anúncio/rastreador recebe resposta vazia (`0.0.0.0`) e o anúncio nunca
carrega. O resto é resolvido normalmente via upstream (Quad9/Cloudflare
por padrão, DNS-over-HTTPS opcional).

Escrito do zero.

> 🛑 **Instalador suspenso — não grave a v1.1.1 nem a v1.1.2** (bug
> crítico: painel e tela de configuração inicial nunca carregam).
>
> **Status em 23/12/2026:** a correção passou no primeiro teste em
> placa real (ESP32-C3 Super Mini): a tela de configuração inicial
> e o painel abriram, que era exatamente o que estava quebrado. O
> teste completo ainda não terminou — falta carregar a lista de
> bloqueio e validar o bloqueio na prática — por isso o instalador
> continua suspenso e não há versão para instalar ainda. A ESP32
> clássica compila, mas ainda não foi testada em placa real.
>
> **Atualizando:** da v1.1.1 pra v1.1.2 é OTA normal pelo painel.
> Da v1.1.0 ou anterior, a tabela de partições mudou e exige regravar
> pelo instalador/USB (OTA não move partição); essa regravação
> **apaga o Wi-Fi, a senha de administrador e a blocklist**: exporte
> um backup antes, configure a plaquinha de novo e reenvie a
> blocklist depois.
>
> **A v1.1.2** corrige achados de uma auditoria externa independente:
> validação exata do host em Origin/Referer no formulário de
> configuração (domínio parecido, tipo `xoads.local.atacante.exemplo`,
> não passa mais), upload nunca encaminhando bytes além do
> Content-Length declarado e avisos de compilação dos testes (testes
> de host agora rodam com avisos tratados como erro).
>
> 🌐 **Site / instalador pelo navegador:** https://itsnotnilo.github.io/XoAds/

## O que ele faz melhor

- **OTA pela web** com partições duplas A/B — sem cabo USB depois da
  primeira gravação. O OTA exige login + header CSRF, recusa downgrade
  e imagem inválida, e imagem que entra em panic-loop faz rollback (o
  app só se marca válido depois de um minuto saudável). Não há
  assinatura criptográfica: quem tem a senha de administrador instala
  firmware, então proteja essa senha. **Nota da v1.1.1:** a tabela de
  partições mudou (o espaço morto do coredump foi pros slots do app,
  porque a imagem da C3 tinha estourado o slot), então atualizar pra
  1.1.1 exige **regravar uma vez pelo instalador do navegador/USB** —
  OTA não move partição. Essa regravação **apaga o Wi-Fi, a senha de
  administrador e a blocklist**, então conte com configurar a
  plaquinha de novo e reenviar a blocklist depois (exporte um backup
  das configurações antes, se quiser — ele não contém senhas). Da
  1.1.1 em diante, atualização volta a ser OTA normal.
- **Blocklist com slots A/B**: o arquivo binário é validado (magic +
  CRC32 + ordenação) antes de ativar, então queda de energia no meio da
  atualização não corrompe a lista ativa. A lista nova é escrita no slot
  inativo (nunca uma terceira cópia temporária) e o slot antigo é
  apagado depois da troca, então atualizações repetidas sempre cabem na
  flash. Atualização automática semanal opcional a partir de uma URL
  (na v1.1.1 ela não precisa mais de 6 horas contínuas ligada pra
  rodar, então ciclos curtos de energia não deixam ela sem rodar).
- **Detecção de CNAME cloaking**: rastreador escondido atrás de CNAME de
  primeira parte é pego inspecionando a resposta.
- **DNS-over-TCP** na porta 53, para respostas grandes/truncadas.
- **Cache** de 32 respostas completas com envelhecimento de TTL e cache
  negativo; 32 consultas simultâneas em voo (máx. 8 por cliente,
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
  senhas de administrador e do Wi-Fi pelo painel. Na v1.1.1, SSID e
  senhas de Wi-Fi/administrador com acento em UTF-8 (ex. `ç`, `ã`,
  `é`) funcionam. Placa virgem expõe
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
  recusado, inclusive via importação de backup.
- **DNS-over-HTTPS (opcional; comportamento da v1.1.1)**: se o DoH
  falhar, as consultas caem pra UDP comum pra casa continuar online
  — mas esse fallback **não é criptografado**, então as consultas
  podem vazar em claro. Se privacidade importa mais que
  disponibilidade, ative **"DoH estrito (sem fallback)"** no painel:
  aí uma falha do DoH não cai pra UDP comum.
- **Painel bilíngue** (bandeiras 🇧🇷/🇺🇸, português por padrão), "liberar
  este domínio" em 1 clique nas consultas recentes, diagnóstico com
  autoteste (sinal do Wi-Fi, latência do upstream, heap, última
  atualização da lista), backup das configurações em JSON (sem senhas) e
  aviso de versão nova das releases do GitHub (nunca atualiza sozinho).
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
  bloqueie no roteador.
- **Sem DNS em IPv6 nesta versão.** Numa rede dual-stack que anuncia
  servidor DNS IPv6 (RDNSS), os aparelhos podem fugir do filtro sem
  sintoma. Desative o anúncio de DNS IPv6 no roteador (ou o IPv6 da
  LAN) pra os aparelhos usarem o DNS IPv4 configurado.
- Se a plaquinha desligar/travar e ela for o **único** DNS configurado,
  a casa fica sem resolver nomes ("sem internet") até ela voltar. O
  watchdog reinicia em ~30 s se algo travar, e dá pra configurar um
  **DNS secundário** opcional no roteador como reserva — veja
  [DNS primário x secundário](#dns-primário-x-secundário) e o
  compromisso envolvido antes de decidir.
- Wi-Fi só **2,4 GHz** (limite do ESP32). Consumo ~0,5 W.

## Hardware

Qualquer placa ESP32 clássica ou ESP32-C3 com Wi-Fi e **4 MB de flash**
(ESP32-C3 Super Mini recomendada; ESP32 clássica DevKit também serve,
mas ainda não foi testada em placa real).
ESP32-S3 **não é suportada** (nunca testada; sem ambiente de build).
Não serve: ESP8266, ESP32-H2 (sem Wi-Fi), módulos de 2 MB.
É preciso um cabo USB **de dados** pra primeira gravação.

## Instalar sem compilar (kit da release)

O [kit da release](https://github.com/ItsNotNILO/XoAds/releases/tag/v1.1.2)
traz a imagem **factory** completa (bootloader +
partições + firmware num arquivo só) e a `blocklist.bin` pronta com
69.234 domínios (OISD small):

- ESP32-C3 Super Mini: `XoAds-v1.1.2-ESP32-C3-factory.bin`
- ESP32 clássica (DevKit): `XoAds-v1.1.2-ESP32-factory.bin`

⚠️ **Atualizando da v1.1.0:** a tabela de partições mudou, então a
atualização exige regravar (instalador/USB) e apaga o Wi-Fi, a senha
de administrador e a blocklist — exporte um backup antes, configure
a plaquinha de novo e reenvie a blocklist.

Gravação pelo navegador, sem instalar nada: abra o
[Adafruit WebSerial ESPTool](https://adafruit.github.io/Adafruit_WebSerial_ESPTool/)
no **Chrome ou Edge** do PC (Web Serial; não conte com o Brave), conecte a
placa com cabo USB **de dados**, segure **BOOT**, aperte **RST/EN**, solte
o BOOT, clique em **Connect** e escolha a porta da placa. Depois
**Choose a file…** no arquivo factory da sua placa, confira
**Offset 0x0** e clique em **Program**. Ao terminar, aperte RST/EN.

Os arquivos `firmware-*-v1.1.2.bin` (sem "factory") são só o aplicativo:
servem para OTA pelo painel, **não** para a primeira gravação.

Depois da primeira configuração (abaixo), entre no painel
`http://xoads.local`, em **Configuração → Blocklist pronta** escolha a
`blocklist.bin` do kit e clique em **Enviar blocklist do PC**. Não
precisa hospedar arquivo nem rodar Python.

## Primeira configuração

1. Ligue a plaquinha numa fonte USB. Ela cria a rede Wi-Fi
   **`XoAds-Setup`** (senha `xoads-setup`).
2. Conecte nela e abra **http://192.168.4.1** (desligue os dados móveis
   se a página não abrir). Escolha seu Wi-Fi de 2,4 GHz, crie a senha de
   administrador (8+ caracteres) e salve. (Na v1.1.1 o SSID e as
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
rastreadores (na v1.1.1 Xiaomi/MIUI e Sentry não são mais bloqueados
inteiros) — a lista completa **não** vai dentro do firmware. O kit
traz a `blocklist.bin` pronta (OISD small, 69.234 domínios) para enviar
pelo painel. Para gerar uma nova no PC:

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
blocklist agora**. Com a URL salva, ela se atualiza sozinha uma vez por
semana (na v1.1.1, sem precisar de 6 horas contínuas ligada).
Formatos aceitos pelo builder: hosts, AdGuard (`||dominio^`) e
lista simples de domínios; `--allow dominio` exclui falsos positivos.

> Nota de integridade: o download HTTPS valida o certificado TLS contra
> CAs raiz fixadas, além do CRC32 + validação de formato/ordenação antes
> de ativar; a lista antiga é mantida se algo falhar, e host com CA
> desconhecida é recusado.

## Painel web (`http://xoads.local`)

Bilíngue (bandeiras 🇧🇷/🇺🇸, português por padrão): estatísticas,
pausar/retomar (5/30 min), seletores de categoria, upstreams, DoH
opcional com TLS validado (fallback pra UDP comum se o DoH falhar —
as consultas podem vazar em claro — ou "DoH estrito (sem
fallback)"), modo de bloqueio (IP nulo ou NXDOMAIN),
SafeSearch/YouTube restrito, interruptor anti-rebinding, listas
permitir/bloquear sempre, registros locais (`nas.lan=192.168.1.10`,
`*.lab.lan=...`), consultas recentes (opt-in) com liberar em 1 clique,
diagnóstico com autoteste, backup das configurações (JSON, sem
senhas; a importação mostra um resumo e é validada com rigor — na
v1.1.1 um backup/config antigo com upstream privado, URL com
credencial ou fragmento, listas muito longas ou registro local
público pode ser recusado, com mensagem indicando o campo a
corrigir), aviso de
versão nova (enxerga pré-releases), OTA, sair, troca de senha de
administrador/Wi-Fi, reiniciar e reset de fábrica. Segurar o botão
**BOOT por 5 s** (depois de 15 s ligada) também reseta tudo. Se o
Wi-Fi cair, ela continua tentando pra sempre — roteador lento depois
de apagão não deixa mais a casa sem DNS — e depois de ~45 s também
reabre a rede `XoAds-Setup` pra você corrigir
sem resetar (na v1.1.1 esse AP de recuperação fecha de novo após um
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
Da 1.1.1 pra 1.1.2: OTA normal pelo painel, sem perder nada. Da
1.1.0 ou anterior: regravar pelo instalador/USB (OTA não move
partição), o que apaga o Wi-Fi, a senha de administrador e a
blocklist — exporte um backup das configurações antes, configure a
plaquinha de novo e reenvie a blocklist depois. Se a importação do
backup for recusada pela validação mais rígida, a mensagem indica o
campo a corrigir.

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
downgrade e arquivo sem versão) e envie em **Sistema → Atualizar
firmware**. O build falha se a imagem passar do slot OTA. A
plataforma do PlatformIO é fixada (`espressif32@9.0.0`) pra build
reproduzível; as duas placas compilam por padrão.

Testes de host (parser DNS/hash/CRC, sem placa):

```bash
tools/run_host_tests.sh   # -Wall -Wextra -Wpedantic -Werror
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
tests/host_test.cpp               testes de host
```

## Licença

MIT — veja [LICENSE](LICENSE). Use, modifique, venda: só mantenha o aviso de copyright.
