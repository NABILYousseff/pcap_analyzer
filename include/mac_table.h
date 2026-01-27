#ifndef MAC_TABLE_H
#define MAC_TABLE_H

#include <stdint.h>
#include <stddef.h>
#include "uthash.h"

/* ========================================================================== */
/* == Types publics pour le suivi des adresses MAC et la gestion des routeurs */
/* ========================================================================== */

/* Représente une adresse MAC reçue du module analyseur */
typedef struct mac_t {
  unsigned char addr[6];
} mac_t;

typedef struct ip_mac_entry {
  uint32_t ip;
  unsigned char (*macs)[6];
  size_t count, cap;
  UT_hash_handle hh;
} ip_mac_entry_t;

/** @brief Entrée de table de hachage mappant une adresse MAC à plusieurs adresses IP. */
typedef struct mac_ip_entry {
  unsigned char mac[6]; /**< Adresse MAC (clé) */
  uint32_t *ips;        /**< Tableau alloué dynamiquement des adresses IP associées */
  size_t count, cap;    /**< Nombre courant et capacité du tableau ips */
  UT_hash_handle hh;    /**< Gestionnaire UTHash */
} mac_ip_entry_t;

/** @brief Entrée de table de hachage mappant une adresse IP à une chaîne de SE. */
typedef struct ip_os_entry {
  uint32_t ip;      /**< Adresse IP (clé) */
  char os[32];      /**< Chaîne du système d'exploitation détecté */
  UT_hash_handle hh;/**< Gestionnaire UTHash */
} ip_os_entry_t;

/** @brief Entrée de table de hachage pour le suivi des candidats routeurs et leurs scores. */
typedef struct router_candidate {
  unsigned char mac[6];   /**< Adresse MAC du candidat (clé) */
  size_t seen_count;      /**< Compte pour la détection basée sur TTL */
  int confidence_score;   /**< Score pour la détection basée sur le trafic passerelle */
  UT_hash_handle hh;      /**< Gestionnaire UTHash */
} router_candidate_t;

/** @brief (Dépréciée) Entrée de table de hachage pour le suivi de la popularité des requêtes ARP. */
typedef struct arp_popularity {
  uint32_t ip;        /**< Adresse IP (clé) */
  int requests;       /**< Nombre de requêtes ARP vues pour cette IP */
  UT_hash_handle hh;  /**< Gestionnaire UTHash */
} arp_popularity_t;

/** @brief Un nœud dans une structure Union-Find. Représente soit une adresse MAC soit une IP. */
typedef struct uf_node {
  struct uf_node *parent; /**< Pointeur vers le nœud parent de l'ensemble */
  int rank;               /**< Rang utilisé pour l'optimisation union-by-rank */
  int candidate;          /**< Drapeau : 1 si cet ensemble contient un candidat routeur */
} uf_node_t;

/** @brief Mappe une adresse MAC à son nœud Union-Find correspondant. */
typedef struct mac_node {
  unsigned char mac[6];
  uf_node_t *uf;
  UT_hash_handle hh;
} mac_node_t;

/** @brief Mappe une adresse IP à son nœud Union-Find correspondant. */
typedef struct ip_node2 {
  uint32_t ip;
  uf_node_t *uf;
  UT_hash_handle hh;
} ip_node2_t;

/**
 * @brief Représentation publique d'un cluster de routeur détecté.
 * Contient l'ID assigné au routeur et les listes des adresses MAC et IP associées.
 */
typedef struct router_cluster {
  char router_id[16];

  unsigned char (*macs)[6];
  size_t mac_count;

  uint32_t *ips;
  size_t ip_count;

} router_cluster_t;

/**
 * @brief Itérateur opaque pour parcourir les clusters de routeurs détectés.
 * Le pointeur interne ne doit pas être modifié directement.
 */
typedef struct router_cluster_iter {
  void *ptr; /* opaque internal pointer */
} router_cluster_iter_t;




/* ========================================================================== */
/* == API publique                                                         == */
/* ========================================================================== */

/**
 * @brief Ajoute une association MAC-vers-IP à la table.
 * Cette fonction est le point d'entrée principal pour alimenter les données réseau
 * au moteur de topologie. Elle effectue également les vérifications initiales de
 * candidature routeur basées sur TTL.
 *
 * @param ip L'adresse IP observée (en ordre d'octets de l'hôte).
 * @param mac L'adresse MAC associée.
 * @param ttl La valeur Time-To-Live de l'en-tête du paquet IP.
 */
void mac_table_add(uint32_t ip, const mac_t *mac, uint8_t ttl);

/**
 * @brief Associe une adresse IP donnée à une chaîne de SE détectée.
 * Ces informations peuvent être utilisées ultérieurement pour affiner la logique
 * de détection de routeur.
 *
 * @param ip L'adresse IP (ordre d'octets de l'hôte).
 * @param os_str Une chaîne représentant le SE détecté (ex. : "windows", "linux").
 */
void mac_table_set_ip_os(uint32_t ip, const char *os_str);

/**
 * @brief Enregistre une requête ARP pour une adresse IP cible spécifique.
 * Ces données étaient destinées à une heuristique de détection de routeur basée
 * sur la popularité, qui a depuis été dépréciée en faveur de méthodes plus fiables.
 *
 * @param target_ip L'adresse IP demandée dans une requête ARP "who-has".
 */
void mac_table_report_arp_request(uint32_t target_ip); 

/**
 * @brief Marque une adresse MAC comme candidate routeur de haute confiance.
 * Cela est généralement appelé lorsque le trafic est observé franchissant une
 * frontière entre réseaux privés et publics (trafic passerelle).
 *
 * @param mac L'adresse MAC à marquer comme routeur.
 */
void mac_table_report_router(const unsigned char *mac);

/**
 * @brief Finalise l'analyse et exécute les algorithmes de détection et clustering de routeurs.
 * Cette fonction consolide toutes les données collectées, applique des heuristiques
 * (cardinalité, analyse TTL, trafic passerelle) et construit les clusters de routeurs finaux.
 *
 * @param subnet_id_for_ip Un pointeur de fonction (actuellement inutilisé) pour la logique future.
 */
void mac_table_finalize_and_detect_routers(int (*subnet_id_for_ip)(uint32_t ip));

/**
 * @brief Récupère une chaîne d'adresses MAC séparées par des points-virgules pour une IP donnée.
 * Note : Utilise un tampon interne statique ; le résultat n'est pas réentrant.
 *
 * @param ip L'adresse IP à interroger.
 * @return Une chaîne constante d'adresses MAC (ex. : "xx:xx:xx:xx:xx:xx;yy:yy:yy:yy:yy:yy").
 */
const char *mac_table_get_macs_for_ip(uint32_t ip);

/**
 * @brief Récupère l'entrée brute de la table de hachage pour une IP, y compris son tableau MAC.
 * Cela fournit un accès direct et efficace à la liste des adresses MAC associées.
 *
 * @param ip L'adresse IP à interroger.
 * @return Un pointeur vers la structure ip_mac_entry_t, ou NULL si non trouvée.
 */
ip_mac_entry_t *mac_table_get_raw_macs_for_ip(uint32_t ip);

/**
 * @brief Vérifie si une adresse MAC a au moins une IP associée.
 * @param mac L'adresse MAC de 6 octets à vérifier.
 * @return 1 si elle a des IPs associées, 0 sinon.
 */
int mac_table_mac_has_ip(const unsigned char mac[6]);

/**
 * @brief Récupère l'ID du routeur associé à une adresse IP donnée.
 * Note : Utilise un tampon interne statique ; le résultat n'est pas réentrant.
 *
 * @param ip L'adresse IP à interroger.
 * @return Une chaîne contenant l'ID du routeur (ex. : "Router01"), ou "" si aucun.
 */
const char *mac_table_get_router_id_for_ip(uint32_t ip);

/* --- Router Cluster Enumeration --- */
router_cluster_t *mac_table_router_first(router_cluster_iter_t *it);
router_cluster_t *mac_table_router_next(router_cluster_iter_t *it);

/**
 * @brief Libère toute la mémoire allouée par le module mac_table.
 * Ceci doit être appelé à la fin du programme pour éviter les fuites mémoire.
 */
void mac_table_free(void);

#endif
