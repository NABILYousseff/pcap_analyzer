#ifndef UTILS_H
#define UTILS_H

#include <stdint.h>
#include <stddef.h>

void ip_to_str(uint32_t ip_host_order, char *buf, size_t len);
int  str_to_ip(const char *s, uint32_t *out);

void mac_to_str(const unsigned char mac[6], char *buf, size_t len);

#endif

