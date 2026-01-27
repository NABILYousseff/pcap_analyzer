#ifndef EXTERNAL_HOSTS_H
#define EXTERNAL_HOSTS_H

#include <stdint.h>

/* Initialize the external hosts tracking module */
void external_hosts_init(void);

/**
 * Register an external host.
 * @param ip            The IPv4 address in host byte order.
 * @param protocols_str A string describing protocols (e.g., "TCP:443;TCP:80").
 * @param dns_name      The associated DNS name (optional, pass "" if unknown).
 */
void external_hosts_add(uint32_t ip, const char *protocols_str, const char *dns_name);

/**
 * Export the registered external hosts to a CSV file.
 * Format: ip,protocols,dns_name
 * @param filename The output path (e.g., "external.csv").
 * @return 0 on success, -1 on failure.
 */
int external_hosts_export_csv(const char *filename);

/* Free all resources */
void external_hosts_free(void);

#endif
