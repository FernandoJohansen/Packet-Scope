# Arquitetura

```
                 +-----------+     bytes + caplen      +-----------+
 arquivo/placa ->| capture.c |------------------------>|  main.c   |
                 |  (libpcap)|   struct capture_packet | (orquestra)|
                 +-----------+                         +-----+-----+
                                                             |
            +----------------+----------------+--------------+-------------+
            v                v                v                            v
       decode.c           dns.c            flow.c                      detect.c
   (puro: camadas)   (puro: mensagens)  (tabela de conexões)      (janela por par)
            |                |                |                            |
            +----------------+--------+-------+----------------------------+
                                      v
                                  output.c  -> stdout / stderr (texto ou JSON)
```

| Módulo | Responsabilidade | Não faz |
|---|---|---|
| `cli.c` | `argv` para `struct cli_options`, validação de combinações | abrir nada |
| `capture.c` | tudo que é libpcap: abrir, filtrar, gravar, laço, privilégios | interpretar bytes |
| `decode.c` | enlace, VLAN, ARP, IP, TCP, UDP, ICMP para `struct packet` | E/S, alocação, libpcap |
| `dns.c` | mensagem DNS para `struct dns_message` | E/S, alocação, libpcap |
| `flow.c` | tabela hash de conexões, expiração, estado TCP | imprimir: avisa por callback |
| `detect.c` | portas distintas por par origem/destino | imprimir: devolve `scan_alert` |
| `output.c` | texto e JSON, e todo o escape | decidir o que mostrar |
| `main.c` | liga as peças, sinais, contadores, código de saída | lógica de protocolo |

`bytes.h` (leitura big-endian) e `siphash.h` são funções `static inline` compartilhadas.

## Regras que o código mantém

1. **Só `capture.c` inclui `pcap.h`.** O resto do programa compila e é testado sem a libpcap.
2. **`decode.c` e `dns.c` são puros.** Mesma entrada, mesma saída, sem estado global. É o que
   permite testá-los com um buffer qualquer e entregá-los ao libFuzzer.
3. **Todo acesso passa por `take()`**, que compara `restante < necessário` antes de avançar. Não
   existe soma com valor vindo do pacote do lado esquerdo de uma comparação.
4. **Um tamanho declarado só encolhe a visão** (`limit()` em `decode.c`), nunca a estende.
5. **Bytes da rede chegam ao terminal só por `output_escaped`, `output_json_string` ou
   `dns_name_to_text`.** O resto do que é impresso são números e endereços formatados.
6. **Toda memória tem teto**: 65536 fluxos, 8192 pares no detector, 32 registros por mensagem DNS.
7. **O tempo é o do pacote.** `flow.c` e `detect.c` não consultam o relógio do sistema, então ler um
   arquivo dá sempre o mesmo resultado.

## Status de um pacote

`DECODE_OK < DECODE_TRUNCATED < DECODE_MALFORMED`. O pior status encontrado fica, com a camada onde
apareceu, e as camadas que eram válidas continuam preenchidas. Assim um pacote cortado depois das
portas ainda alimenta a tabela de fluxos.

## Ordem na abertura

`open_capture()` em `main.c`: abrir a fonte, abandonar privilégios, conferir o link type, compilar o
filtro, criar o arquivo de `-w`. Só o primeiro passo precisa de privilégio.

## Encerramento

`run()` tem um único ponto de saída (`cleanup:`). O handler de sinal só marca uma flag e chama
`pcap_breakloop`; tabela final, resumo e liberação acontecem no fluxo normal. Os handlers são
desfeitos antes de a captura ser fechada, para não apontarem para memória liberada.
