/*
 * Linked into a copy of pktscope with -Wl,--wrap=pcap_close. It delivers a
 * signal at the worst moment: right after the capture handle was freed. A
 * handler still installed there would use freed memory.
 */
#include <signal.h>
#include <stdlib.h>
#include <string.h>

#include <pcap/pcap.h>

void __real_pcap_close(pcap_t *pcap);
void __wrap_pcap_close(pcap_t *pcap);

void __wrap_pcap_close(pcap_t *pcap)
{
    __real_pcap_close(pcap);
    const char *name = getenv("TEST_SIGNAL");
    raise(name != NULL && strcmp(name, "TERM") == 0 ? SIGTERM : SIGINT);
}
