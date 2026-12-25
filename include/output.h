/* Text and JSON rendering. Any byte that came from the network goes through
 * output_escaped or output_json_string before it reaches a terminal. */
#ifndef PKTSCOPE_OUTPUT_H
#define PKTSCOPE_OUTPUT_H

#include <stdio.h>

#include "capture.h"
#include "decode.h"
#include "detect.h"
#include "dns.h"
#include "flow.h"

/* Printable ASCII is kept and anything else becomes \xNN. '\' and '"' get a
 * backslash, so the text cannot fake an escape nor close the quotes around it. */
void output_escaped(FILE *out, const uint8_t *bytes, size_t len);

/* Writes a quoted JSON string. Bytes above 0x7F become \u00NN, so the output is
 * valid UTF-8 whatever the input is. */
void output_json_string(FILE *out, const uint8_t *bytes, size_t len);

void output_interface(FILE *out, const struct capture_interface *interface);

void output_packet_text(FILE *out, const struct capture_packet *raw, const struct packet *pkt);
void output_packet_json(FILE *out, const struct capture_packet *raw, const struct packet *pkt);

/* status is the verdict on the DNS message as part of its packet. */
void output_dns_text(FILE *out, const struct capture_packet *raw, const struct packet *pkt,
                     const struct dns_message *dns, enum decode_status status);
void output_dns_json(FILE *out, const struct capture_packet *raw, const struct packet *pkt,
                     const struct dns_message *dns, enum decode_status status);

void output_flow_header(FILE *out);
void output_flow_text(FILE *out, const struct flow *flow, enum flow_end reason);
void output_flow_json(FILE *out, const struct flow *flow, enum flow_end reason);

void output_alert_text(FILE *out, const struct scan_alert *alert);
void output_alert_json(FILE *out, const struct scan_alert *alert);

void output_hexdump(FILE *out, const uint8_t *data, size_t len);

#endif
