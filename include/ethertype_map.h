#ifndef ETHERTYPE_MAP_H
#define ETHERTYPE_MAP_H

#include <stdint.h>

/**
 * @brief Loads EtherType to name mappings from a text file.
 *
 * The file format should be: 0x<hex_value> <name>
 * e.g., 0x88CC LLDP
 *
 * @param path Path to the ethertypes.txt file.
 * @return 0 on success, -1 on failure.
 */
int ethertype_map_load(const char *path);

/**
 * @brief Looks up the name for a given EtherType.
 *
 * @param etype The EtherType value.
 * @return A constant string with the name, or NULL if not found.
 */
const char *ethertype_name_for(uint16_t etype);

/**
 * @brief Frees all memory used by the EtherType map.
 */
void ethertype_map_free(void);

#endif /* ETHERTYPE_MAP_H */
