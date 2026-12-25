# Packet Scope

[![ci](https://github.com/FernandoJohansen/Packet-Scope/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/FernandoJohansen/Packet-Scope/actions/workflows/ci.yml)

O `pktscope` é um analisador de pacotes de rede de linha de comando, em C17, sobre a libpcap.
Decodifica tráfego de uma interface ao vivo ou de um arquivo, acompanha conexões, lê DNS e aponta
port scans.

O foco é tratar todo byte de pacote como hostil: decodificador puro com checagem de limites, fuzzing,
sanitizers e testes de tamanhos mentirosos em cada camada.

[English version](README.md)

## Como é a saída

Saída real, das capturas geradas pela suíte de testes:

```console
$ ./pktscope -r valid_ipv6.pcap -c 2
2024-01-01T00:00:00.000000Z [2001:db8::10]:3333 > [2001:db8::80]:4444 UDP len=24
2024-01-01T00:00:00.001000Z [2001:db8::10]:3333 > [2001:db8::80]:4444 UDP len=24
2 packets read, 0 malformed, 0 truncated

$ ./pktscope -r valid_dns.pcap --dns -f "udp[8:2] = 0x1003 or udp[8:2] = 0x1008"
2024-01-01T00:00:00.003000Z 192.0.2.53:53 > 192.0.2.10:40053 DNS response id=0x1003 NOERROR MX example.com
    answer: example.com 300 MX 10 mail.example.com
    authority: example.com 300 NS ns1.example.com
    additional: ns1.example.com 300 A 192.0.2.53
2024-01-01T00:00:00.008000Z 192.0.2.10:40053 > 192.0.2.53:53 DNS query id=0x1008 A \027[31mred.a\.b.x\010y
2 packets read, 0 malformed, 0 truncated

$ ./pktscope -r scan.pcap --detect
ALERT 2024-01-01T00:00:01.900000Z port scan: 198.51.100.66 > 192.0.2.10, 20 distinct ports in 1.900000 s
120 packets read, 0 malformed, 0 truncated
```

O segundo nome DNS tentou injetar uma sequência de escape no terminal. Saiu como texto inofensivo.

## Instalação

Precisa de um compilador C17, make e libpcap 1.10 ou mais nova. Os testes também usam Python 3, e o
fuzzing usa clang.

```sh
sudo pacman -S --needed gcc make libpcap python clang     # Arch Linux
sudo apt-get install gcc make libpcap-dev python3 clang   # Debian, Ubuntu

make
sudo make install          # opcional; PREFIX=/usr/local por padrão
```

Ler arquivos não exige privilégio. Para capturar ao vivo, dê ao binário uma única capability em vez
de rodar como root:

```sh
sudo setcap cap_net_raw=eip ./pktscope
```

## Uso

```sh
pktscope -r captura.pcap                 # lê arquivo ('-' para stdin)
pktscope -i wlan0                        # captura ao vivo
pktscope -i wlan0 -f "tcp port 443"      # filtro BPF, também com -r
pktscope -r captura.pcap --flows         # tabela de conexões
pktscope -r captura.pcap --dns           # consultas e respostas DNS
pktscope -r captura.pcap --detect        # alertas de port scan
pktscope -r captura.pcap --json          # um objeto JSON por linha
pktscope -l                              # lista interfaces
```

| Opção | Efeito |
|---|---|
| `-c N` | para após N pacotes |
| `-x` | acrescenta hexdump à visão de pacotes |
| `-w ARQUIVO` | também grava os pacotes em um pcap |
| `--scan-ports N` | portas distintas que geram um alerta (padrão 20) |
| `--scan-window S` | janela de detecção em segundos (padrão 10) |

As visões podem ser combinadas. Dados vão para stdout; erros, alertas em texto e o resumo final vão
para stderr. Com `--json`, os alertas também saem em stdout. Códigos de saída: 0 sucesso, 1 erro de
execução, 2 uso incorreto.

## Arquitetura

`capture.c` é o único arquivo que conhece a libpcap. `decode.c` e `dns.c` são puros: recebem ponteiro
e tamanho, preenchem uma struct e devolvem um status, sem E/S nem alocação. `flow.c` e `detect.c`
guardam estado com teto de memória, e `output.c` formata tudo e escapa o que veio da rede.

Algumas escolhas que valem a leitura:

- Checagens escritas como `restante < necessário`: não há soma que possa estourar.
- Campos lidos byte a byte; o buffer nunca é convertido em struct.
- "Truncado" (a captura acabou) e "malformado" (o pacote mente) são distinguidos.
- Ponteiros de compressão DNS só podem ir para trás, o que torna ciclos impossíveis.
- A tabela de conexões usa SipHash com chave aleatória, contra ataque de colisão.
- Com sudo, os privilégios caem logo após abrir a captura, antes de o arquivo de saída existir.

Mais em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DECISIONS.md](docs/DECISIONS.md) e
[docs/ESTUDO.md](docs/ESTUDO.md). Para testar ao vivo: [docs/TESTE_AO_VIVO.md](docs/TESTE_AO_VIVO.md).

## Testes

```sh
make -j test              # testes unitários e de integração
make -j asan              # os mesmos, com AddressSanitizer e UndefinedBehaviorSanitizer
make -j2 fuzz             # libFuzzer, 60 s por alvo (FUZZ_TIME=n para mudar)
```

- `tests/gen_pcaps.py` monta cada captura byte a byte: tráfego normal e pacotes cortados ou com
  tamanhos falsos em cada camada. Só usa endereços de documentação.
- Todo prefixo de todo pacote válido é decodificado a partir de um bloco de heap do tamanho exato, e
  o AddressSanitizer acusa um único byte lido a mais. Pacote cortado nunca pode parecer malformado.
- A saída é comparada com arquivos revisados em `tests/expected`.
- 3000 pacotes corrompidos ao acaso passam por todas as visões; a saída precisa continuar em ASCII
  imprimível e JSON válido.
- Um binário de teste dispara SIGINT e SIGTERM logo depois de a captura ser liberada, para provar que
  o handler de sinal não consegue mais tocá-la.
- Os dois alvos de fuzzing rodaram 5 minutos cada com o clang 23.1.7: 52,8 milhões de entradas no
  decodificador e 14,3 milhões no DNS, sem nenhum crash. Como controle, erros de um byte plantados de
  propósito foram achados em menos de 20 segundos. O CI repete 60 segundos por alvo.

Nenhum teste precisa de root.

## Desempenho

Leitura de um arquivo de 197 MiB com um milhão de pacotes, saída em `/dev/null`, mediana de 5
execuções em um notebook Core i7-1185G7 (gcc 16.2.1, build release):

| Visão | Tempo | Pacotes/s |
|---|---|---|
| padrão | 1,58 s | 0,63 M |
| `--json` | 3,67 s | 0,27 M |
| `--dns` | 1,21 s | 0,83 M |
| `--flows` | 1,23 s | 0,81 M |
| `--detect` | 0,34 s | 2,97 M |

`--detect` quase não imprime, então é o mais próximo do custo de só decodificar; nas outras visões,
formatar texto domina. O pico de memória foi 13,6 MiB. Para reproduzir: `make bench`, que gera o
arquivo na primeira execução.

## Limitações

- DNS só em UDP porta 53: sem TCP, mDNS, DoT ou DoH.
- Sem remontagem de streams TCP nem de fragmentos IP. Fragmentos posteriores não têm portas, então
  não entram na tabela de conexões.
- O estado TCP segue só as flags; números de sequência não são validados.
- Checksums não são verificados: com checksum offload, capturas locais pareceriam erradas.
- O detector de scan usa limiar: não vê scans lentos, distribuídos ou que não usem SYN, e pode acusar
  programas legítimos que abrem muitas portas.
- Com `setcap`, o processo mantém `CAP_NET_RAW` enquanto roda. Com sudo, tudo é abandonado.
- Jumbogramas IPv6 e pacotes BIG TCP do Linux aparecem como malformados.
- Timestamps têm precisão de microssegundos, também nos arquivos gravados com `-w`.

## Uso legal e ético

Capture apenas em redes próprias ou com autorização explícita. Interceptar tráfego alheio é crime no
Brasil e em muitos países. O pktscope é passivo: nunca envia pacotes.

## Licença

[MIT](LICENSE)
