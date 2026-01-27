#ifndef OS_DETECT_H
#define OS_DETECT_H

#include <stdint.h>

/* Call this for every outbound TCP SYN we see (from a host we're profiling). */
void os_detect_on_tcp_syn(uint32_t ip,
                          uint8_t ttl,
                          uint16_t win,
                          const uint8_t *opts,
                          int opt_len);

/* Get OS label for an IP.
 * fallback_ttl is used if we never saw a SYN/options for that IP.
 * Returns strings like: "windows", "linux", "macos/bsd", "router/embedded", "unknown"
 */
const char *guess_os_for_ip(uint32_t ip, uint8_t fallback_ttl);

/* Reset all OS fingerprinting state (called at end of run if you want). */
void os_detect_reset(void);

#endif

