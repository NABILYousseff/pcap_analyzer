#include "external_ip.h"
#include "uthash.h"
#include "utils.h" /* for ip_to_str */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct external_host_entry {
  uint32_t ip;
  char protocols[256];
  char dns_name[256];
  UT_hash_handle hh;
} external_host_entry_t;

static external_host_entry_t *external_hosts = NULL;

void external_hosts_init(void) { external_hosts = NULL; }

void external_hosts_add(uint32_t ip, const char *protocols_str,
                        const char *dns_name) {
  external_host_entry_t *entry;
  HASH_FIND_INT(external_hosts, &ip, entry);

  if (!entry) {
    entry = calloc(1, sizeof(external_host_entry_t));
    entry->ip = ip;
    HASH_ADD_INT(external_hosts, ip, entry);
  }

  // Merge protocols instead of overwriting to handle multiple observations.
  if (protocols_str && protocols_str[0]) {
    char temp_protocols[256]; // strtok modifies the string, so we need a copy
    strncpy(temp_protocols, protocols_str, sizeof(temp_protocols) - 1);
    temp_protocols[sizeof(temp_protocols) - 1] = '\0';

    char *protocol = strtok(temp_protocols, ";");
    while (protocol != NULL) {
      // Check if the protocol already exists to avoid duplicates.
      // A simple strstr is not enough (e.g., "TCP:80" matches "TCP:8080").
      // We must check for the token being surrounded by start/end of string or ';'.
      char *found = strstr(entry->protocols, protocol);
      int exists = 0;
      while (found) {
        // Check left boundary
        int left_ok = (found == entry->protocols) || (*(found - 1) == ';');
        // Check right boundary
        char *right = found + strlen(protocol);
        int right_ok = (*right == '\0') || (*right == ';');

        if (left_ok && right_ok) {
          exists = 1;
          break;
        }
        found = strstr(found + 1, protocol);
      }

      if (!exists) {
        if (entry->protocols[0] != '\0') {
          strncat(entry->protocols, ";", sizeof(entry->protocols) - strlen(entry->protocols) - 1);
        }
        strncat(entry->protocols, protocol, sizeof(entry->protocols) - strlen(entry->protocols) - 1);
      }
      protocol = strtok(NULL, ";");
    }
  }

  // Update DNS if provided
  if (dns_name && dns_name[0]) {
    // This logic remains overwrite, assuming one canonical DNS name per IP.
    strncpy(entry->dns_name, dns_name, sizeof(entry->dns_name) - 1);
    entry->dns_name[sizeof(entry->dns_name) - 1] = '\0';
  }
}

int external_hosts_export_csv(const char *filename) {
  FILE *f = fopen(filename, "w");
  if (!f) {
    perror("external_hosts_export_csv");
    return -1;
  }

  // Header
  fprintf(f, "ip,protocols,dns_name\n");

  external_host_entry_t *entry, *tmp;
  // Iterate and write
  HASH_ITER(hh, external_hosts, entry, tmp) {
    char ip_str[64];
    ip_to_str(entry->ip, ip_str, sizeof(ip_str));

    // Write CSV line. Enqueue strings in quotes to handle special chars.
    fprintf(f, "%s,\"%s\",\"%s\"\n", ip_str, entry->protocols, entry->dns_name);
  }

  fclose(f);
  return 0;
}

void external_hosts_free(void) {
  external_host_entry_t *entry, *tmp;
  HASH_ITER(hh, external_hosts, entry, tmp) {
    HASH_DEL(external_hosts, entry);
    free(entry);
  }
}
