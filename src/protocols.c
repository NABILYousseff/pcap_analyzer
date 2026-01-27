#include "protocols.h"
#include "uthash.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct service_entry {
  char kind; /* 'T' or 'U' */
  uint16_t port;
  char name[64];
  UT_hash_handle hh;
} service_entry_t;

static service_entry_t *service_map = NULL;

static void strtolower_str(char *s) {
  for (; *s; ++s)
    *s = (char)tolower((unsigned char)*s);
}

int load_service_map(const char *path) {
  FILE *f = fopen(path, "r");
  if (!f)
    return -1;

  char line[256];
  while (fgets(line, sizeof(line), f) != NULL) {
    char proto[16], svc[64];
    unsigned int port;
    char *p = line;

    /* skip whitespace */
    while (*p && isspace((unsigned char)*p))
      p++;
    if (*p == '#' || *p == '\0')
      continue; /* comment or empty */

    if (sscanf(p, "%15s %u %63s", proto, &port, svc) != 3) {
      continue; /* malformed line */
    }

    strtolower_str(proto);
    char kind;
    if (strcmp(proto, "tcp") == 0)
      kind = 'T';
    else if (strcmp(proto, "udp") == 0)
      kind = 'U';
    else
      continue; /* ignore unknown */

    service_entry_t *e = NULL;
    /* We need a composite key kind+port, but we can hash on port
       and disambiguate on kind manually since collisions are few. */
    for (e = service_map; e != NULL; e = e->hh.next) {
      if (e->kind == kind && e->port == (uint16_t)port)
        break;
    }
    if (e)
      continue; /* already have */

    e = calloc(1, sizeof(service_entry_t));
    e->kind = kind;
    e->port = (uint16_t)port;
    strncpy(e->name, svc, sizeof(e->name) - 1);
    e->name[sizeof(e->name) - 1] = '\0';
    HASH_ADD(hh, service_map, port, sizeof(uint16_t), e);
  }

  fclose(f);
  return 0;
}

const char *service_name_for(char kind, uint16_t port) {
  service_entry_t *e;
  for (e = service_map; e != NULL; e = e->hh.next) {
    if (e->kind == kind && e->port == port) {
      return e->name;
    }
  }
  return NULL;
}

void free_service_map(void) {
  service_entry_t *e, *tmp;
  HASH_ITER(hh, service_map, e, tmp) {
    HASH_DEL(service_map, e);
    free(e);
  }
}
