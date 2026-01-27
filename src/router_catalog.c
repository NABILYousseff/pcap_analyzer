#include "router_catalog.h"
#include "mac_table.h"
#include "oui_db.h"

#include <arpa/inet.h> /* INET_ADDRSTRLEN */
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================
 *  Write routers to JSON file
 * ============================================================ */

int router_catalog_write_json(const char *path) {
  FILE *f = fopen(path, "w");
  if (!f) {
    perror("router_catalog");
    return -1;
  }

  fprintf(f, "{\n  \"routers\": [\n");

  router_cluster_iter_t it;
  router_cluster_t *cl = mac_table_router_first(&it);

  int first = 1;
  /* [PATCH] Strict Output Filter */
  while (cl) {
    /* FIX: Do not output if no IPs or no ID was assigned */
    if (cl->ip_count == 0 || cl->router_id[0] == '\0') {
      cl = mac_table_router_next(&it);
      continue;
    }

    if (!first)
      fprintf(f, ",\n");
    first = 0;

    fprintf(f, "    {\n");
    fprintf(f, "      \"router_id\": \"%s\",\n", cl->router_id);

    /* (Keep existing MAC/IP printing logic) */
    fprintf(f, "      \"macs\": [");
    for (size_t i = 0; i < cl->mac_count; ++i) {
      char m[32];
      snprintf(m, sizeof(m), "%02x:%02x:%02x:%02x:%02x:%02x", cl->macs[i][0],
               cl->macs[i][1], cl->macs[i][2], cl->macs[i][3], cl->macs[i][4],
               cl->macs[i][5]);
      const char *vendor = oui_vendor_for_mac(cl->macs[i]);
      fprintf(f, "%s\"%s (%s)\"", (i ? ", " : ""), m, vendor);
    }
    fprintf(f, "],\n");

    fprintf(f, "      \"ips\": [");
    for (size_t i = 0; i < cl->ip_count; ++i) {
      char ipbuf[INET_ADDRSTRLEN];
      struct in_addr a;
      a.s_addr = htonl(cl->ips[i]);
      inet_ntop(AF_INET, &a, ipbuf, sizeof(ipbuf));
      fprintf(f, "%s\"%s\"", (i ? ", " : ""), ipbuf);
    }
    fprintf(f, "]\n");
    fprintf(f, "    }");

    cl = mac_table_router_next(&it);
  }

  fprintf(f, "\n  ]\n}\n");
  fclose(f);
  return 0;
}
