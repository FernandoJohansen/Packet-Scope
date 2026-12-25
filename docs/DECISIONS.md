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
