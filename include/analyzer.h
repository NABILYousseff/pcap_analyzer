#ifndef ANALYZER_H
#define ANALYZER_H

#include <stdint.h>
#include "external_ip.h"
#include "mac_table.h"
#include "os_detect.h"
#include "protocols.h"
#include "router_catalog.h"
#include "uthash.h"
#include "ethertype_map.h"
#include "oui_db.h"
#include "utils.h"
#include <arpa/inet.h>
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @file analyzer.h
 * @brief Fichier d'en-tête pour le module d'analyse principal.
 *
 * Définit les structures de données et l'interface publique pour l'orchestrateur
 * d'analyse réseau. Ce module est responsable de la lecture des fichiers PCAP,
 * de la coordination des passes d'analyse et de la génération des fichiers de sortie.
 */

/* ========================================================================== */
/* == Structures de Données pour l'Analyse Réseau                          == */
/* ========================================================================== */

/** @brief Représente une adresse MAC Ethernet. */
typedef struct {
  unsigned char mac[6];
} eth_mac_t;

/** @brief Suit les protocoles de couche 2 (EtherTypes) non-IP vus pour une MAC. */
typedef struct l2_proto_entry {
  uint16_t etype;
  UT_hash_handle hh;
} l2_proto_entry_t;

/** @brief Suit chaque adresse MAC source unique vue dans la capture. */
typedef struct seen_mac_entry {
  unsigned char mac[6];
  l2_proto_entry_t *protocols; /**< Ensemble d'EtherTypes non-IP observés. */
  UT_hash_handle hh;
} seen_mac_entry_t;

/** @brief Suit l'utilisation des IP pour différencier les hôtes actifs des adresses de broadcast. */
typedef struct ip_usage {
  uint32_t ip;
  int seen_as_source; /**< Drapeau indiquant si l'IP a été vue comme source. */
  UT_hash_handle hh;
} ip_usage_t;

/** @brief Stocke les adresses de broadcast potentielles pour une vérification ultérieure. */
typedef struct bcast_candidate {
  uint32_t ip;
  UT_hash_handle hh;
} bcast_candidate_t;

/** @brief Un nœud dans un ensemble Union-Find, utilisé pour regrouper les IP en sous-réseaux. */
typedef struct ipnode {
  uint32_t ip;
  UT_hash_handle hh;
} ipnode_t;

/** @brief Suit les protocoles (ports TCP/UDP, ICMP) associés à un hôte. */
typedef struct proto_entry {
  uint8_t kind; /**< 'T' pour TCP, 'U' pour UDP, 'I' pour ICMP. */
  uint16_t port; /**< Numéro de port (0 pour ICMP). */
  UT_hash_handle hh;
} proto_entry_t;

/** @brief Structure principale pour suivre les informations d'un hôte, y compris les protocoles et le TTL. */
typedef struct host_proto {
  uint32_t ip;
  proto_entry_t *protos; /**< Table de hachage des protocoles vus pour cet hôte. */
  uint8_t seen_ttl;      /**< TTL le plus élevé observé pour cet hôte. */
  UT_hash_handle hh;
} host_proto_t;

/**
 * @brief Exécute le processus d'analyse complet sur un fichier PCAP donné.
 *
 * C'est la fonction d'analyse principale qui orchestre l'ensemble du processus :
 * - Passe 1 : Analyse les paquets IP pour identifier les hôtes, les protocoles et les routeurs potentiels.
 * - Passe 2 : Analyse le trafic ARP pour construire les sous-réseaux et associer les IP aux MAC.
 * - Finalise la détection des routeurs et génère les fichiers de sortie.
 *
 * @param pcap_path Chemin vers le fichier PCAP d'entrée.
 * @param services_path Chemin vers le fichier de définition des services (ex: "services.txt").
 * @param json_out Chemin pour le fichier de sortie JSON contenant les détails des sous-réseaux et des hôtes.
 * @param csv_out Chemin pour le fichier de sortie CSV pour une vue à plat des hôtes/protocoles.
 * @return 0 on success, -1 on failure.
 */
int run_analysis(const char *pcap_path, const char *services_path,
                 const char *oui_db_path, const char *ethertypes_path,
                 const char *json_out, const char *csv_out, const char *routers_out, const char *external_out);

#endif
