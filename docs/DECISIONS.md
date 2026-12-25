# Decisões

Decisões pequenas, com a opção escolhida e o motivo. Em ordem de fase.

## Fase 1: base

- **`_DEFAULT_SOURCE` como macro de feature test.** `pcap.h` usa `u_int` e `u_char`, que a glibc
  esconde com `-std=c17` estrito. `_GNU_SOURCE` também resolveria, mas liberaria extensões demais.
- **Um diretório de build por compilador e variante** (`build/<cc>/<variante>`). Trocar de gcc para
  clang, ou de release para ASan, nunca mistura objetos. O binário release é copiado para
  `./pktscope` só quando muda, para não perder a capability dada com `setcap`.
- **`-U_FORTIFY_SOURCE` antes do `-D`.** Algumas distribuições (Ubuntu, usada no CI) já definem a
  macro no compilador, e a redefinição viraria erro com `-Werror`.
- **Combinações sem sentido são recusadas com código 2**, em vez de ignoradas: `-x` com `--json` ou
  com outra visão, `--scan-*` sem `--detect`, `-l` com qualquer outra opção.
- **`-w -` é recusado.** A stdout já leva o relatório; misturar os dois corromperia o pcap.
  `-r -` (stdin) é aceito, porque a libpcap já oferece isso.
- **As visões podem ser combinadas** (`--flows --dns --detect`). Sem nenhuma, a saída é uma linha
  por pacote.
- **`--scan-ports` vai até 1024 e `--scan-window` até 3600.** O teto existe para que o pior caso de
  memória do detector seja calculável.

## Fase 2: leitura e decodificação

- **"Truncado" e "malformado" são coisas diferentes.** Se faltam bytes porque a captura acabou, é
  truncado; se faltam porque um tamanho declarado não os permite, é malformado. A struct `view` em
  `decode.c` lembra quem impôs o limite. Uma captura com snaplen curto não é um ataque.
- **Um tamanho declarado maior que o capturado conta como truncado.** O decodificador só recebe
  `caplen`, então não tem como saber se o cabeçalho mentiu ou se a captura cortou. O que foi
  capturado continua sendo decodificado.
- **Só `bytes.h` e, depois, `siphash.h` não têm um `.c`.** São funções `static inline` pequenas
  usadas por mais de um módulo; a lista de arquivos em `src/` fica como foi especificada.
- **Limites: 4 tags VLAN e 8 cabeçalhos de extensão IPv6.** Tráfego real usa até 2 e cerca de 3.
  Passar do limite marca o pacote como malformado.
- **IPv4 com `total length` 0 é malformado.** O Linux gera isso só com BIG TCP em captura local,
  recurso desligado por padrão. Jumbogramas IPv6 também não são aceitos.
- **Checksums não são verificados**: com checksum offload, a captura local vê valores ainda não
  preenchidos pela placa.
- **Horário sempre em UTC**, para que a saída não dependa da máquina. Timestamps vêm do arquivo e
  são limitados na entrada (`capture.c`), para nenhuma conta posterior poder estourar.
- **Bytes fora do ASCII viram `\xNN` no terminal e `\u00NN` no JSON.** 0x80-0x9F são controles C1,
  que alguns terminais interpretam como escape; por isso UTF-8 também não passa.
- **Mensagens geradas pela própria libpcap não ficam nos arquivos esperados**: mudam entre versões.
