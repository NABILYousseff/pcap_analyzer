#include "utils.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

void ip_to_str(uint32_t ip_host_order, char *buf, size_t len) {
  struct in_addr a = {htonl(ip_host_order)};
  const char *res = inet_ntop(AF_INET, &a, buf, len);
  if (!res) {
    snprintf(buf, len, "0.0.0.0");
  }
}

int str_to_ip(const char *s, uint32_t *out) {
  struct in_addr a;
  if (inet_pton(AF_INET, s, &a) != 1)
    return -1;
  *out = ntohl(a.s_addr);
  return 0;
}

void mac_to_str(const unsigned char mac[6], char *buf, size_t len) {
  snprintf(buf, len, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2],
           mac[3], mac[4], mac[5]);
}
