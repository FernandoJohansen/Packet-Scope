# Roteiro de teste ao vivo

Use só em rede própria ou autorizada. Troque `wlan0` pela sua interface (`./pktscope -l`).

## 1. Permissão

```sh
make
./pktscope -i wlan0; echo "código: $?"       # esperado: instrução do setcap e código 1
sudo setcap cap_net_raw=eip ./pktscope
getcap ./pktscope                             # esperado: cap_net_raw=eip
```

O `setcap` precisa ser repetido quando o binário é recompilado. Para desfazer:
`sudo setcap -r ./pktscope`.

## 2. Captura, filtro e encerramento

```sh
./pktscope -i wlan0 -c 5
./pktscope -i wlan0 -f "tcp port 443"         # abra um site; encerre com Ctrl+C
```

Esperado no Ctrl+C: resumo com lidos, malformados, truncados e descartados pelo kernel, e código 0.

## 3. DNS, fluxos e JSON

```sh
./pktscope -i wlan0 --dns                     # em outro terminal: dig archlinux.org
./pktscope -i wlan0 --flows                   # navegue um pouco; a tabela sai no Ctrl+C
./pktscope -i wlan0 --json | head -3
```

Se `--dns` não mostrar nada, o sistema deve estar usando DNS sobre HTTPS/TLS. `dig @1.1.1.1
archlinux.org` força uma consulta em UDP 53. Com systemd-resolved, consultas locais passam por `lo`.

## 4. Detecção de port scan, só contra a própria máquina

```sh
./pktscope -i lo --detect
# em outro terminal, 30 portas em sequência:
python3 -c 'import socket
for p in range(20000, 20030):
    s = socket.socket(); s.settimeout(0.2); s.connect_ex(("127.0.0.1", p)); s.close()'
```

Esperado: um único alerta, na 20ª porta.

## 5. Gravação e descarte de privilégios

```sh
./pktscope -i wlan0 -c 20 -w /tmp/teste.pcap && ./pktscope -r /tmp/teste.pcap
sudo setcap -r ./pktscope
sudo ./pktscope -i wlan0 -w /tmp/sudo.pcap &  # gere tráfego
grep -E '^(Uid|Gid|Groups|CapEff)' /proc/$(pgrep -nx pktscope)/status
ls -l /tmp/sudo.pcap                          # esperado: dono é você, não root
sudo pkill -INT -x pktscope
```

Esperado: `Uid` e `Gid` seus nas quatro colunas e `CapEff` zerado, com a captura funcionando.

## Sem sudo nenhum

Um user namespace dá uma `lo` isolada onde a captura é permitida:

```sh
unshare -rn sh -c 'ip link set lo up; ./pktscope -i lo -c 4 & sleep 1; ping -c2 127.0.0.1; wait'
```
