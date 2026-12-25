# Guia de estudo

Para defender este projeto em entrevista. Leia com o código aberto ao lado.

## 1. O caminho de um pacote

Exemplo: `./pktscope -r captura.pcap --flows`, com um segmento TCP sobre IPv4.

1. **`main.c`, `main`** chama **`cli.c`, `cli_parse`**. `getopt_long` preenche `struct cli_options`;
   `validate` recusa combinações sem sentido (código 2).
2. **`main.c`, `open_capture`** abre a fonte com **`capture.c`, `capture_open_file`**, chama
   `capture_drop_privileges` e traduz o link type da libpcap para o `enum link_type` do projeto.
3. **`main.c`, `prepare_views`** pega a semente com `getrandom` e cria a tabela de fluxos.
4. **`capture.c`, `capture_run`** entra em `pcap_loop`. Para cada pacote, a libpcap chama
   `on_packet`, que normaliza o timestamp, grava no arquivo de `-w` se houver, e repassa bytes e
   `caplen` a **`main.c`, `handle_packet`**.
5. **`decode.c`, `decode_packet`** cria uma `struct view` com os bytes capturados e desce as camadas:
   - `decode_ethernet` consome 14 bytes com `take`;
   - `skip_vlan_tags` consome as tags, até 4;
   - `decode_ipv4` valida versão, IHL e tamanho total, e chama `limit`, que corta o padding;
   - `decode_transport` confere se não é um fragmento posterior;
   - `decode_tcp` valida o data offset e preenche portas, flags, seq e ack.
6. **`flow.c`, `flow_table_add`** expira os inativos, monta a chave normalizada (`make_key`), calcula
   o SipHash, procura (`find`) ou insere (`insert`), soma os contadores (`account`), avança o estado
   TCP (`advance_state`) e move o fluxo para o fim da lista de uso.
7. No fim do arquivo, **`main.c`, `process`** chama `flow_table_finish`. Cada fluxo passa por
   `show_flow` e **`output.c`, `output_flow_text`**.
8. `print_summary` escreve o resumo em stderr e `run` libera tudo no rótulo `cleanup`.

Com `--dns`, o passo 6 é `show_dns`: `dns_parse` lê a carga UDP e `judge_dns` decide se o problema é
corte da captura ou mentira do pacote. Com `--detect`, é `detect_scan`.

## 2. As decisões que mais importam

**Parsers puros.** `decode.c` e `dns.c` recebem ponteiro e tamanho e devolvem um status. Sem E/S, sem
alocação, sem libpcap. O ganho: o mesmo código roda no programa, no teste unitário e no fuzzer.

**`restante < necessário`.** Em `take`, a conta é `v->len < n`. A forma `offset + n > tamanho` pode
estourar quando `n` vem do pacote e fazer a checagem passar. Aqui não há soma para estourar.

**Ler byte a byte.** Converter o buffer para `struct iphdr *` é comportamento indefinido se o endereço
estiver desalinhado (e depois do Ethernet, com 14 bytes, está), viola strict aliasing e depende da
ordem de bytes da máquina. `read_be16` e `read_be32` não têm nenhum dos três problemas. Com
otimização, os compiladores costumam reduzir isso a uma carga e uma inversão de bytes.

**Truncado não é malformado.** `ends_at_capture` guarda quem impôs o limite atual. Falta de bytes no
fim da captura é normal com snaplen; falta de bytes dentro de um tamanho declarado é mentira.

**Ponteiros DNS só para trás.** Cada salto cai estritamente antes do trecho atual. Uma sequência
estritamente decrescente de inteiros não negativos termina, então não há ciclo. O limite de 32
saltos é uma segunda barreira e limita o custo.

**SipHash com semente aleatória.** Quem envia pacotes escolhe as chaves da tabela. Com um hash
previsível, dá para mandar milhares de fluxos ao mesmo bucket e transformar O(1) em O(n).

**Lista LRU intrusiva.** Resolve três problemas com uma estrutura: expirar, despejar no limite e dar
ordem determinística à saída.

**Privilégio pelo menor tempo.** Só abrir o socket exige privilégio. Grupos, gid e uid caem nessa
ordem, e o código tenta voltar a ser root para provar que não consegue.

## 3. Bugs reais encontrados e corrigidos

O fuzzing **não achou nenhum bug**: 5 minutos por alvo, 52,8 milhões de entradas em `decode` e 14,3
milhões em `dns`. Não diga o contrário em entrevista. Para saber se o fuzzer funcionava, plantei um
erro de um byte em cada parser, e ele achou os dois em menos de 20 segundos. Os problemas reais
apareceram lendo a saída, revisando o código e testando os próprios testes:

1. **Aspas não escapadas em TXT** (`output.c`, `output_escaped`). Um registro TXT com `"` saía como
   `"quo"te"`. Um servidor hostil poderia fechar as aspas e forjar outras strings na linha. Notei ao
   ler a saída antes de aceitá-la como arquivo esperado. Correção: escapar `"`, com teste em
   `test_output.c`.
2. **Handler de sinal com ponteiro solto** (`main.c`). O handler usa um ponteiro global para a captura.
   Um Ctrl+C depois de `capture_close` chamaria `pcap_breakloop` em memória liberada. Achado em
   revisão, antes do commit. Correção: `restore_signal_handlers` antes de fechar. A janela
   é de microssegundos, então o teste não depende de sorte: `signal_after_close.c` intercepta
   `pcap_close` com `--wrap` do linker e dispara o sinal logo depois da liberação. Recoloquei o bug de
   propósito, e o teste falhou.
3. **`-l` retornava 0 com o disco cheio** (`main.c`, `list_interfaces`). A saída é bufferizada, e o
   erro só aparece no `fflush`. Correção: `flush_stdout`, com teste usando `/dev/full`.
4. **Dependência circular** entre `capture.c` e `output.c`, porque a listagem de interfaces imprimia
   direto. Correção: um callback, como nos pacotes.
5. **Testes que não testavam**:
   - o relógio da tabela de fluxos podia voltar no tempo sem nenhum teste falhar. Descobri quebrando
     o código de propósito (teste de mutação). Agora há `test_late_packet_is_not_born_idle`, e minha
     primeira versão dele também não pegava o erro: faltava um pacote na sequência;
   - o teste de SIGINT com leitura bloqueada soltava a referência ao pipe. O Python poderia fechá-lo,
     e o programa terminaria por fim de arquivo, não pelo sinal;
   - o teste de colisão da tabela hash dependia de probabilidade. Com `max_buckets = 1`, a colisão é
     garantida.

A lição do item 5: cobertura diz que a linha rodou, não que alguém notaria se ela estivesse errada.

## 4. Quinze perguntas prováveis

**1. Como você garante que não há leitura fora dos limites?**
Todo consumo passa por `take`, em `decode.c` e em `dns.c`, exceto a leitura de nomes, que faz a
própria checagem em `read_name`. Para verificar, `test_prefixes.c` decodifica todos os prefixos de
cada pacote válido, cada um em um bloco de heap do tamanho exato, sob ASan: um byte lido a mais já
aborta. Quando troquei `<` por uma checagem errada de propósito, o teste pegou.

**2. Por que `caplen` e não `len`?**
`len` é o tamanho na rede; `caplen` é o que está na memória. Com snaplen menor, `len` é maior que o
buffer. `len` só aparece na contagem de bytes dos fluxos e no JSON.

**3. O que acontece se o IPv4 disser 1500 bytes e só houver 60?**
`limit` não estende a visão: marca truncado e segue com o que existe. Se disser menos que o próprio
cabeçalho, é malformado e a decodificação para ali.

**4. Por que não interpretar portas em fragmentos?**
Só o primeiro fragmento tem o cabeçalho TCP/UDP. Nos outros, aqueles bytes são dados do usuário, e um
atacante poderia fazer aparecer a porta que quisesse. Veja `decode_transport`.

**5. Como funciona a proteção contra ciclo no DNS?**
Em `read_name`, `target >= run_start` é erro. `run_start` recebe `target` a cada salto, então só
diminui. Há testes de ponteiro para si mesmo, ciclo de dois e o limite exato de saltos.

**6. Um pacote de 100 bytes diz ter 65535 registros. Qual o custo?**
O dos 100 bytes. Cada volta de `read_records` consome bytes ou retorna erro. Não há alocação
proporcional à contagem, e no máximo 32 registros são guardados.

**7. Como a tabela junta os dois sentidos da conexão?**
`make_key` serializa os dois extremos e põe o menor primeiro. A e B geram a mesma chave em qualquer
sentido. Quem é o cliente fica guardado à parte, na `struct flow`.

**8. Por que serializar a chave em vez de usar `memcmp` na struct?**
Structs podem ter padding com lixo; dois valores iguais teriam bytes diferentes. A chave é um vetor
de 39 bytes sem buracos.

**9. O que acontece em um SYN flood?**
A tabela chega a 65536 fluxos e passa a despejar o menos recente, imprimindo-o como `evicted`. A
memória fica limitada (184 bytes por fluxo em x86_64, cerca de 11,5 MiB, mais os buckets). O preço é
que fluxos legítimos podem ser despejados antes do fim.

**10. Por que o relógio do pacote e não o do sistema?**
Ler um arquivo de ontem com o relógio de hoje expiraria tudo. Com o tempo do pacote, o resultado é
reproduzível. Em `flow.c` o relógio é o maior timestamp visto, para tolerar pacotes fora de ordem.

**11. Como o detector evita um alerta por pacote e como limita a memória?**
Depois de alertar, o par fica mudo até `silent_until`. A memória é alocada uma vez: 1024 conjuntos de
8 pares. O ponto fraco é que mais de 8 pares ativos no mesmo conjunto fazem o mais antigo sair.

**12. Como alguém escaparia do detector?**
Indo devagar, dividindo o scan entre várias origens, varrendo uma porta em muitas máquinas, ou usando
FIN, NULL ou UDP. É um detector por limiar; está documentado que alerta é indício.

**13. O que o handler de sinal pode fazer?**
Só funções async-signal-safe. O meu marca `volatile sig_atomic_t` e chama `pcap_breakloop`. Nada de
`printf` ou `free`. Sem `SA_RESTART`, para um `read` bloqueado retornar.

**14. Um nome DNS pode atacar o terminal?**
Não: `dns_name_to_text` só emite ASCII visível e escreve o resto como `\DDD`. TXT passa por
`output_escaped`. Bytes acima de 0x7F também são escapados, porque 0x9B é um CSI de 8 bits. O fuzzer
verifica isso e um teste confere que a saída do programa inteiro só tem ASCII imprimível.

**15. O que você faria diferente ou a seguir?**
DNS sobre TCP, que exige remontagem de streams; zerar capabilities quando o binário usa `setcap`;
um filtro seccomp depois da abertura; e trocar as constantes de limite por opções, se houver
necessidade real. O detector poderia contar também destinos distintos por porta, para pegar
varredura horizontal.

## 5. Por onde começar

1. `take`, `limit` e `decode_ipv4` em `src/decode.c`: a ideia central de segurança.
2. `read_name` em `src/dns.c`: a prova de terminação.
3. `flow_table_add`, `make_key` e `end_entry` em `src/flow.c`: estrutura de dados sob ataque.

Exercício útil: quebre uma dessas funções de propósito, rode `make asan` e explique qual teste falhou
e por quê.
