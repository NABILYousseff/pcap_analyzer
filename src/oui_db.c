#include "oui_db.h"
#include "uthash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct oui_entry {
    unsigned char oui[3]; // The 3-byte OUI is the key
    char *vendor;         // Vendor name
    UT_hash_handle hh;
} oui_entry_t;

static oui_entry_t *oui_table = NULL;

int oui_db_load(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        perror("oui_db_load");
        return -1;
    }

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#' || line[0] == '\n') {
            continue;
        }

        unsigned int b1, b2, b3;
        char vendor_name[128];
        if (sscanf(line, "%x:%x:%x %127[^\n]", &b1, &b2, &b3, vendor_name) == 4) {
            oui_entry_t *entry = malloc(sizeof(oui_entry_t));
            if (!entry) continue;

            entry->oui[0] = (unsigned char)b1;
            entry->oui[1] = (unsigned char)b2;
            entry->oui[2] = (unsigned char)b3;
            entry->vendor = strdup(vendor_name);

            HASH_ADD(hh, oui_table, oui, 3, entry);
        }
    }

    fclose(f);
    return 0;
}

const char *oui_vendor_for_mac(const unsigned char mac[6]) {
    oui_entry_t *entry;
    HASH_FIND(hh, oui_table, mac, 3, entry);
    return entry ? entry->vendor : "Unknown";
}

void oui_db_free(void) {
    oui_entry_t *entry, *tmp;
    HASH_ITER(hh, oui_table, entry, tmp) {
        HASH_DEL(oui_table, entry);
        free(entry->vendor);
        free(entry);
    }
    oui_table = NULL;
}
