#include "ethertype_map.h"
#include "uthash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct ethertype_entry {
    uint16_t etype;     // The EtherType is the key
    char name[64];      // Protocol name
    UT_hash_handle hh;
} ethertype_entry_t;

static ethertype_entry_t *ethertype_table = NULL;

int ethertype_map_load(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        perror("ethertype_map_load");
        return -1;
    }

    char line[128];
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#' || line[0] == '\n') {
            continue;
        }

        unsigned int etype_val;
        char name_buf[64];
        if (sscanf(line, "0x%x %63s", &etype_val, name_buf) == 2) {
            ethertype_entry_t *entry = malloc(sizeof(ethertype_entry_t));
            if (!entry) continue;

            entry->etype = (uint16_t)etype_val;
            strncpy(entry->name, name_buf, sizeof(entry->name) - 1);
            entry->name[sizeof(entry->name) - 1] = '\0';

            HASH_ADD(hh, ethertype_table, etype, sizeof(uint16_t), entry);
        }
    }

    fclose(f);
    return 0;
}

const char *ethertype_name_for(uint16_t etype) {
    ethertype_entry_t *entry;
    HASH_FIND(hh, ethertype_table, &etype, sizeof(uint16_t), entry);
    return entry ? entry->name : NULL;
}

void ethertype_map_free(void) {
    ethertype_entry_t *entry, *tmp;
    HASH_ITER(hh, ethertype_table, entry, tmp) {
        HASH_DEL(ethertype_table, entry);
        free(entry);
    }
    ethertype_table = NULL;
}
