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

## Fase 3: captura ao vivo

- **Sem modo promíscuo.** A ferramenta serve para ver o tráfego da própria máquina; em Wi-Fi o modo
  quase não muda nada, e desligado é o padrão menos invasivo.
- **Privilégios caem antes do filtro e do `-w`.** Compilar o filtro é parsing de texto, e o arquivo
  deve pertencer ao usuário. O mesmo caminho vale para `-r` com sudo.
- **Login direto como root só gera aviso**: não há um usuário original para o qual voltar.
- **`SUDO_UID=0` é erro, não exceção.** "Abandonar" root para virar root seria um falso sucesso.
- **Com `setcap`, a `CAP_NET_RAW` continua no processo.** Zerá-la exigiria a libcap ou a syscall
  direta; a única dependência permitida é a libpcap. Fica documentado como limitação.
- **Filtro inválido retorna 1, não 2**: só dá para validá-lo depois de abrir a fonte, porque a
  compilação depende do link type.
- **`-w` recusa o arquivo de entrada comparando inode**, para pegar também links simbólicos.
- **Timestamps em microssegundos**, inclusive no `-w`: um pcap de nanossegundos perde precisão.
- **SIGINT sem `SA_RESTART` e com `SA_RESETHAND`**: uma leitura bloqueada retorna, e um segundo
  Ctrl+C mata o processo se o encerramento travar.

## Fase 4: DNS

- **Ponteiros só podem apontar para antes do início do trecho que os contém.** Cada salto cai em uma
  posição estritamente menor, então um ciclo é impossível por construção. O limite de 32 saltos
  serve só para limitar o custo.
- **Nomes ficam guardados em formato de rede, não como texto.** Um label pode conter `.`; juntar
  tudo com pontos no parser perderia essa diferença. O texto usa `\.` e `\DDD` (RFC 1035).
- **No máximo 4 perguntas e 32 registros são guardados por mensagem.** Os demais são validados e
  contados em `omitted`. É o que permite a struct ter tamanho fixo e o parser não alocar.
- **Contagem falsa só custa o tamanho da mensagem**: toda entrada consome bytes ou falha.
- **DNS sobre TCP fica de fora**: exigiria remontagem de streams, que está fora do escopo. Também
  não são vistos mDNS (porta 5353), DoT e DoH.
- **Tipos sem decodificador aparecem como `TYPEn`** com o tamanho; `OPT` (EDNS) é omitido, porque
  seus campos não significam o que o formato de registro sugere.
- **Problemas de DNS só entram na contagem de malformados com `--dns`**, o único modo em que a
  mensagem é interpretada.

## Fase 5: fluxos

- **SipHash-2-4 com chave de `getrandom`.** Só somar uma semente a um hash simples (FNV, djb2) não
  protege: existem colisões que valem para qualquer semente. O teste usa os vetores dos autores.
- **Lista de uso junto da tabela hash.** O fluxo menos recente fica sempre na ponta, então expirar e
  despejar custam O(1). A mesma lista dá a ordem determinística da saída, sem ordenar: a posição
  nos buckets depende da semente, a ordem de uso não.
- **Fluxos expirados ou despejados são impressos na hora**, com a coluna `ENDED`. Guardá-los para o
  fim anularia o limite de memória; descartá-los esconderia dados.
- **Limite de 65536 fluxos e 300 s de inatividade**, constantes em `flow.h`. No limite, sai o menos
  recente. Um SYN flood pode, portanto, encurtar o registro de fluxos legítimos.
- **O relógio da tabela é o maior timestamp visto** e nunca volta. Pacotes fora de ordem são aceitos
  sem expirar ninguém por engano. Um timestamp absurdo no futuro expira tudo, mas a memória
  continua limitada.
- **Só TCP e UDP viram fluxo.** ICMP não tem portas, e fragmentos posteriores não as carregam: os
  bytes deles não entram na conta. VLAN não faz parte da chave.
- **Bytes são o tamanho do quadro na rede** (`len`), não o da carga.
- **Um SYN em um fluxo já encerrado abre outro fluxo** (`reused`), porque portas são recicladas.
- **`max_buckets` na configuração** permite forçar colisões no teste com um bucket só, em vez de
  depender de sorte ou de copiar o layout da chave.

## Fase 6: detecção de port scan

- **Janela deslizante exata**: guarda o último horário de cada porta, e conta as que têm no máximo S
  segundos. Janelas fixas perderiam um scan dividido entre duas delas. O limite é inclusivo.
- **Depois de um alerta, o par fica mudo por uma janela** e a contagem recomeça do zero. Um scan
  contínuo gera um alerta por janela, não um por pacote.
- **Tabela associativa por conjuntos (1024 x 8), alocada uma vez.** O detector não aloca depois de
  criado, então não existe falta de memória no meio da captura, nem crescimento por ataque. O pior
  caso é 8192 pares x 1024 portas x 16 bytes = 128 MiB; com 20 portas, 2,5 MiB.
- **O preço disso**: com mais de 8 pares ativos no mesmo conjunto, o menos recente é esquecido e um
  scan pode passar. A distribuição usa SipHash, para um atacante não poder escolher o conjunto.
- **Alertas em texto vão para stderr**, como especificado; com `--json`, saem em stdout.

Limitações conhecidas da detecção:

- **Scan lento**: abaixo de N portas por S segundos não há alerta. `--scan-window` maior ajuda, com
  mais falsos positivos.
- **Scan distribuído**: a contagem é por par origem/destino. Muitas origens com poucas portas cada
  uma, ou uma origem varrendo muitas máquinas na mesma porta, não são vistas.
- **Outros tipos de scan**: FIN, NULL, Xmas, ACK e UDP não enviam SYN e não são contados.
- **Falsos positivos**: FTP passivo, clientes P2P, balanceadores e ferramentas de monitoramento abrem
  muitas portas legítimas. O endereço de origem também pode ser forjado: um alerta é um indício.
- **Inundação de origens forjadas** pode expulsar da tabela o par que faz o scan de verdade.

## Fase 7: fuzzing e CI

- **Os alvos verificam propriedades, não só ausência de crash**: carga dentro do buffer, sem porta em
  fragmento, nome DNS sempre em ASCII visível. Um tamanho errado pode não causar acesso inválido.
- **Sementes geradas por `gen_pcaps.py --corpus`** e versionadas; o que o fuzzer descobre fica em
  `build/`, para o repositório não crescer a cada execução.
- **O programa inteiro também recebe 3000 pacotes corrompidos** (semente fixa) em todas as visões. O
  libFuzzer não cobre `output.c`, `flow.c` nem `detect.c`; este teste cobre.
- **Aviso conhecido do `clang --analyze`** em `flow_table_finish` ("use after free"): falso positivo.
  Ele não consegue provar que o primeiro da lista não tem anterior; `unlink_usage` avança
  `table->oldest` antes do `free`. O `gcc -fanalyzer` não aponta nada.
