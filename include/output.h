/* Text and JSON rendering. Any byte that came from the network goes through
 * output_escaped or output_json_string before it reaches a terminal. */
#ifndef PKTSCOPE_OUTPUT_H
#define PKTSCOPE_OUTPUT_H

#include <stdio.h>

#include "capture.h"
#include "decode.h"

/* Printable ASCII is kept; anything else becomes \xNN and '\' becomes "\\". */
void output_escaped(FILE *out, const uint8_t *bytes, size_t len);

/* Writes a quoted JSON string. Bytes above 0x7F become \u00NN, so the output is
 * valid UTF-8 whatever the input is. */
void output_json_string(FILE *out, const uint8_t *bytes, size_t len);

void output_interface(FILE *out, const struct capture_interface *interface);

void output_packet_text(FILE *out, const struct capture_packet *raw, const struct packet *pkt);
void output_packet_json(FILE *out, const struct capture_packet *raw, const struct packet *pkt);
void output_hexdump(FILE *out, const uint8_t *data, size_t len);

#endif
