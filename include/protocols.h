#ifndef PROTOCOLS_H
#define PROTOCOLS_H

#include <stdint.h>

/* Initialize the service map from a file.
 * Return 0 on success, -1 on error.
 */
int load_service_map(const char *path);

/* Look up human-readable service name for a given transport and port.
 * kind: 'T' for TCP, 'U' for UDP.
 * Returns NULL if not found.
 */
const char *service_name_for(char kind, uint16_t port);

/* Free all allocated resources for service map. */
void free_service_map(void);

#endif

