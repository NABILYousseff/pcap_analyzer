#ifndef OUI_DB_H
#define OUI_DB_H

#include <stdint.h>

/**
 * @brief Loads OUI to vendor mappings from a text file.
 *
 * The file format should be: XX:XX:XX Vendor Name
 * e.g., 00:50:56 VMware, Inc.
 *
 * @param path Path to the oui.txt file.
 * @return 0 on success, -1 on failure.
 */
int oui_db_load(const char *path);

/**
 * @brief Looks up the vendor for a given MAC address.
 *
 * @param mac A 6-byte array representing the MAC address.
 * @return A constant string with the vendor name, or "Unknown" if not found.
 */
const char *oui_vendor_for_mac(const unsigned char mac[6]);

/**
 * @brief Frees all memory used by the OUI database.
 */
void oui_db_free(void);

#endif /* OUI_DB_H */
