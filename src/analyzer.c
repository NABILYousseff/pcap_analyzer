/**
 * @file analyzer.c
 * @brief Module orchestrateur de l'analyse réseau.
 *
 * Ce fichier contient la logique principale pour l'analyse des captures réseau.
 * Il effectue deux passes sur le fichier PCAP :
 * 1. Une première passe pour découvrir les hôtes, les protocoles, et identifier
 *    les candidats routeurs en se basant sur le trafic IP.
 * 2. Une seconde passe, plus ciblée sur ARP, pour affiner les associations
 *    IP-MAC et construire la topologie des sous-réseaux.
 *
 * Il gère également l'agrégation des données et la génération des fichiers de
 * sortie JSON et CSV.
 */
#include "analyzer.h"
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>

/** @brief Lit un entier 32-bit en big-endian et le convertit en
 * host-byte-order. */
static inline uint32_t read_be32(const uint8_t *p) {
  uint32_t v;
  memcpy(&v, p, 4);
  return ntohl(v);
}
/** @brief Lit un entier 16-bit en big-endian et le convertit en
 * host-byte-order. */
static inline uint16_t read_be16(const uint8_t *p) {
  uint16_t v;
  memcpy(&v, p, 2);
  return ntohs(v);
}

/** @brief Table de hachage pour stocker toutes les adresses MAC sources uniques
 * vues. */
static seen_mac_entry_t *all_seen_macs = NULL;

/** @brief Détermine si une adresse IP est "intéressante" pour l'analyse (ni
 * 0.0.0.0, ni 255.255.255.255). */
static int is_interesting_ip(uint32_t ip) {
  if (ip == 0 || ip == 0xffffffffu)
    return 0;
  return 1;
}

static int bucket_id(uint32_t ip) {
  uint32_t octet1 = ip >> 24;
  uint32_t octet1_2 = ip >> 16;

  if (ip == 0 || ip == 0xffffffffu)
    return 6;
  if (octet1 == 127)
    return 6;
  if ((ip & 0xf0000000u) == 0xf0000000u)
    return 6;

  if (octet1 == 10)
    return 1; // 10.0.0.0/8
  if (octet1_2 >= 44048 && octet1_2 <= 44063)
    return 2; // 172.16.0.0/12
  if (octet1_2 == 49320)
    return 3; // 192.168.0.0/16

  if (octet1_2 == 43518)
    return 4;

  if (octet1 >= 224 && octet1 <= 239)
    return 5;

  return 0;
}

/** @brief Calcule un masque de sous-réseau à partir d'une longueur de préfixe.
 */
static uint32_t prefix_to_mask_host(int p) {
  return (p >= 32) ? 0xffffffffu : ~((1u << (32 - p)) - 1u);
}
static int leading_zeros(uint32_t x) {
  if (x == 0)
    return 32;
  int n = 0;
  for (int b = 31; b >= 0; --b) {
    if (x & (1u << b))
      break;
    n++;
  }
  return n;
}

/** @brief Table de hachage pour suivre l'utilisation des IP
 * (source/destination). */
static ip_usage_t *usage_table = NULL;
/** @brief Marque une adresse IP comme ayant été vue en tant que source. */
static void mark_source(uint32_t ip) {
  if (!is_interesting_ip(ip))
    return;
  ip_usage_t *u;
  HASH_FIND_INT(usage_table, &ip, u);
  if (!u) {
    u = calloc(1, sizeof(ip_usage_t));
    u->ip = ip;
    HASH_ADD_INT(usage_table, ip, u);
  }
  u->seen_as_source = 1;
}
/** @brief Vérifie si une IP a été vue en tant que source (et est donc un hôte
 * vérifié). */
static int is_verified_host(uint32_t ip) {
  ip_usage_t *u;
  HASH_FIND_INT(usage_table, &ip, u);
  return (u && u->seen_as_source);
}

/** @brief Table de hachage pour les candidats à être une adresse de broadcast.
 */
static bcast_candidate_t *bcast_candidates = NULL;
/** @brief Enregistre une IP comme candidat broadcast si elle a une forme
 * typique (.255, .127, etc.). */
static void record_bcast(uint32_t ip) {
  /* Ignore Public(0)/Multicast(5)/Noise(6) for broadcast detection */
  if (!is_interesting_ip(ip) || bucket_id(ip) >= 5 || bucket_id(ip) == 0)
    return;
  uint8_t l = ip & 0xff;
  if (l == 255 || l == 127 || l == 63 || l == 31 || l == 15) {
    bcast_candidate_t *c;
    HASH_FIND_INT(bcast_candidates, &ip, c);
    if (!c) {
      c = calloc(1, sizeof(bcast_candidate_t));
      c->ip = ip;
      HASH_ADD_INT(bcast_candidates, ip, c);
    }
  }
}
/** @brief Vérifie si une IP est une adresse de broadcast confirmée (candidate
 * mais jamais vue comme source). */
static int is_verified_broadcast(uint32_t ip) {
  bcast_candidate_t *c;
  HASH_FIND_INT(bcast_candidates, &ip, c);
  return (c && !is_verified_host(ip));
}

/** @brief Table de hachage des nœuds IP pour l'algorithme Union-Find de
 * clustering de sous-réseaux. */
static ipnode_t *ipnodes = NULL;
/** @brief Récupère ou crée un nœud Union-Find pour une adresse IP. */
static ipnode_t *ipnode_get(uint32_t ip) {
  ipnode_t *n;
  HASH_FIND_INT(ipnodes, &ip, n);
  if (!n) {
    n = calloc(1, sizeof(ipnode_t));
    n->ip = ip;
    HASH_ADD_INT(ipnodes, ip, n);
  }
  return n;
}
/**
 * @brief Valide les adresses de broadcast en se basant sur l'activité du
 * réseau. Un candidat broadcast est invalidé s'il est vu comme source. Un
 * sous-réseau est inféré si plusieurs hôtes sont vus sur un segment /24 où une
 * adresse .255 est candidate.
 */
static void validate_broadcasts(void) {
  bcast_candidate_t *bc, *tmp;
  HASH_ITER(hh, bcast_candidates, bc, tmp) {
    if (is_verified_host(bc->ip)) {
      HASH_DEL(bcast_candidates, bc);
      free(bc);
    }
  }
}

/** @brief Détecte les adresses MAC de "bruit" (broadcast, multicast IPv4/IPv6).
 */
static int is_valid_mac(const uint8_t *mac) {
  if (mac[0] == 0xff && mac[1] == 0xff && mac[2] == 0xff && mac[3] == 0xff &&
      mac[4] == 0xff && mac[5] == 0xff)
    return 0; // Broadcast
  if (mac[0] == 0x01 && mac[1] == 0x00 && mac[2] == 0x5e)
    return 0; // IPv4 Multicast
  if (mac[0] == 0x33 && mac[1] == 0x33)
    return 0; // IPv6 Multicast
  return 1;
}

#define ETHER_TYPE_ARP 0x0806
#define ETHER_TYPE_IP 0x0800
#define ETHER_TYPE_VLAN 0x8100

/** @brief Analyse l'en-tête Ethernet pour extraire les MACs, l'EtherType et la
 * longueur de l'en-tête. */
static int parse_ether(const uint8_t *pkt, uint32_t caplen, eth_mac_t *dst,
                       eth_mac_t *src, uint16_t *etype, int *hdr_len) {
  if (caplen < 14)
    return 0;
  memcpy(dst->mac, pkt, 6);
  memcpy(src->mac, pkt + 6, 6);
  uint16_t t = read_be16(pkt + 12);
  int off = 14;
  if (t == ETHER_TYPE_VLAN) {
    if (caplen < 18)
      return 0;
    *etype = read_be16(pkt + 16);
    off = 18;
  } else
    *etype = t;
  *hdr_len = off;
  return 1;
}
/** @brief Table de hachage principale qui associe les IP à leurs protocoles et
 * TTL. */
static host_proto_t *host_proto_table = NULL;
/** @brief Met à jour le TTL vu pour un hôte (conserve le TTL le plus élevé). */
static void host_set_ttl(uint32_t ip, uint8_t ttl) {
  if (!is_interesting_ip(ip))
    return;
  host_proto_t *h;
  HASH_FIND_INT(host_proto_table, &ip, h);
  if (!h) {
    h = calloc(1, sizeof(host_proto_t));
    h->ip = ip;
    HASH_ADD_INT(host_proto_table, ip, h);
  }
  if (h->seen_ttl == 0 || ttl > h->seen_ttl)
    h->seen_ttl = ttl;
}
/** @brief Ajoute un protocole (port TCP/UDP ou ICMP) à la liste des protocoles
 * vus pour un hôte. */
static void host_add_proto(uint32_t ip, char kind, uint16_t port) {
  if (!is_interesting_ip(ip))
    return;
  host_proto_t *h;
  HASH_FIND_INT(host_proto_table, &ip, h);
  if (!h) {
    h = calloc(1, sizeof(host_proto_t));
    h->ip = ip;
    HASH_ADD_INT(host_proto_table, ip, h);
  }
  proto_entry_t *p;
  HASH_ITER(hh, h->protos, p, p) if (p->kind == kind && p->port == port) return;
  p = calloc(1, sizeof(proto_entry_t));
  p->kind = kind;
  p->port = port;
  HASH_ADD(hh, h->protos, port, sizeof(uint16_t), p);
}

/**
 * @brief Première passe d'analyse sur le fichier PCAP.
 *
 * Cette passe se concentre sur les paquets IP pour :
 * - Identifier tous les hôtes (IP sources/destinations).
 * - Détecter les protocoles (TCP/UDP/ICMP) et les TTL pour l'empreinte d'OS.
 * - Identifier les routeurs potentiels en analysant le trafic qui traverse les
 * "buckets" (privé <-> public).
 * - Suivre toutes les adresses MAC et les protocoles de couche 2 non-IP
 * associés.
 */
static void pass1(const char *fname) {
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pc = pcap_open_offline(fname, errbuf);
  if (!pc) {
    fprintf(stderr, "%s\n", errbuf);
    exit(1);
  }
  const u_char *data;
  struct pcap_pkthdr *hdr;
  int rc;
  while ((rc = pcap_next_ex(pc, &hdr, &data)) >= 0) {
    if (rc == 0)
      continue;
    eth_mac_t esrc, edst;
    uint16_t etype;
    int ehlen;
    if (!parse_ether(data, hdr->caplen, &edst, &esrc, &etype, &ehlen))
      continue;

    /* Suivre toutes les MAC sources valides et leurs protocoles L2 */
    if (is_valid_mac(esrc.mac)) {
      seen_mac_entry_t *entry;
      HASH_FIND(hh, all_seen_macs, esrc.mac, 6, entry);
      if (!entry) {
        entry = calloc(1, sizeof(seen_mac_entry_t));
        memcpy(entry->mac, esrc.mac, 6);
        HASH_ADD(hh, all_seen_macs, mac, 6, entry);
      }
      /* Si ce n'est pas un paquet IP/ARP standard, enregistrer l'EtherType */
      if (etype != ETHER_TYPE_IP && etype != ETHER_TYPE_ARP) {
        l2_proto_entry_t *p_entry;
        HASH_FIND(hh, entry->protocols, &etype, sizeof(uint16_t), p_entry);
        if (!p_entry) {
          p_entry = calloc(1, sizeof(l2_proto_entry_t));
          p_entry->etype = etype;
          HASH_ADD(hh, entry->protocols, etype, sizeof(uint16_t), p_entry);
        }
      }
    }

    /* Filtrer les MAC de bruit de la SOURCE uniquement. Permet de traiter le
     * multicast en destination. */
    if (!is_valid_mac(esrc.mac))
      continue;

    const uint8_t *pl = data + ehlen;
    uint32_t len = (hdr->caplen > ehlen) ? hdr->caplen - ehlen : 0;
    if (etype == ETHER_TYPE_ARP) {
      if (len < 28)
        continue;
      uint32_t spa = read_be32(pl + 14), tpa = read_be32(pl + 24);
      if (is_interesting_ip(spa)) {
        ipnode_get(spa);
        mark_source(spa);
      }
      if (is_interesting_ip(tpa)) {
        ipnode_get(tpa);
        record_bcast(tpa);
        mac_table_report_arp_request(tpa);
      }
      mac_t sm;
      memcpy(sm.addr, esrc.mac, 6);
      if (is_interesting_ip(spa))
        mac_table_add(spa, &sm, 255);
    } else if (etype == ETHER_TYPE_IP) {
      if (len < 20)
        continue;
      uint8_t ihl = (pl[0] & 0xf) * 4;
      if (len < ihl)
        continue;
      uint8_t ttl = pl[8], proto = pl[9];
      uint32_t sip = read_be32(pl + 12), dip = read_be32(pl + 16);

      /* Le "Gardien" : Logique stricte de détection de routeur basée sur les
       * buckets */
      int bucket_s = bucket_id(sip);
      int bucket_d = bucket_id(dip);

      /* Cas A: Privé -> Public. La MAC de destination est un candidat routeur.
       */
      if ((bucket_s >= 1 && bucket_s <= 4) && bucket_d == 0) {
        if (is_valid_mac(edst.mac))
          mac_table_report_router(edst.mac);
      }

      /* Cas B: Public -> Privé. La MAC source est un candidat routeur. */
      if (bucket_s == 0 && (bucket_d >= 1 && bucket_d <= 4)) {
        mac_table_report_router(esrc.mac);
      }

      if (is_interesting_ip(sip)) {
        ipnode_get(sip);
        mark_source(sip);
        host_set_ttl(sip, ttl);
      }
      if (is_interesting_ip(dip)) {
        ipnode_get(dip);
        record_bcast(dip);
      }
      mac_t sm;
      memcpy(sm.addr, esrc.mac, 6);
      if (is_interesting_ip(sip))
        mac_table_add(sip, &sm, ttl);

      const uint8_t *l4 = pl + ihl;
      uint32_t l4len = (len > ihl) ? len - ihl : 0;
      if (is_interesting_ip(sip)) {
        if (proto == 6 && l4len >= 20) {
          uint16_t dport = read_be16(l4 + 2);
          if (l4[13] & 2) {
            host_add_proto(sip, 'T', dport);

            uint8_t tcp_hdr_len = ((l4[12] & 0xF0) >> 4) * 4;
            uint8_t opt_kinds[16];
            int parsed_opt_len = 0;

            if (tcp_hdr_len > 20 && l4len >= tcp_hdr_len) {
              const uint8_t *raw_opts = l4 + 20;
              int raw_opt_len = tcp_hdr_len - 20;
              int i = 0;
              while (i < raw_opt_len && parsed_opt_len < 16) {
                uint8_t kind = raw_opts[i];
                opt_kinds[parsed_opt_len++] = kind;
                if (kind == 0 || kind == 1) {
                  i++;
                } else {
                  if (i + 1 >= raw_opt_len || raw_opts[i + 1] < 2)
                    break;
                  i += raw_opts[i + 1];
                }
              }
            }
            os_detect_on_tcp_syn(sip, ttl, read_be16(l4 + 14),
                                 (parsed_opt_len > 0) ? opt_kinds : NULL,
                                 parsed_opt_len);
          }
        } else if (proto == 17 && l4len >= 8)
          host_add_proto(sip, 'U', read_be16(l4 + 2));
        else if (proto == 1 && l4len > 0 && l4[0] == 8)
          host_add_proto(sip, 'I', 0);
      }
    }
  }
  pcap_close(pc);
}

/** @brief Structure interne pour la construction des clusters de sous-réseaux.
 */
typedef struct cluster {
  uint32_t net;
  uint32_t count;
  char **member_ips;
  int bucket, prefix_len, id;
  uint32_t broadcast;
  UT_hash_handle hh;
} cluster_t;

/** @brief Structure for pre-pass counting of hosts per /24 subnet. */
typedef struct net24_count {
  uint32_t net24;
  int count;
  UT_hash_handle hh;
} net24_count_t;

/** @brief Fonction principale qui orchestre toutes les étapes de l'analyse. */
int run_analysis(const char *source_path, const char *services_path,
                 const char *ethertypes_path, const char *oui_db_path,
                 const char *json_out, const char *csv_out,
                 const char *routers_out, const char *external_out) {
  if (load_service_map(services_path) != 0)
    fprintf(stderr, "Warn: svcs\n");

  if (ethertype_map_load(ethertypes_path) != 0)
    fprintf(stderr, "Warn: could not load data/ethertypes.txt\n");
  if (oui_db_load(oui_db_path) != 0)
    fprintf(stderr, "Warn: could not load data/oui.txt\n");

  struct stat path_stat;
  if (stat(source_path, &path_stat) != 0) {
    fprintf(stderr, "Error accessing path %s: %s\n", source_path,
            strerror(errno));
    return -1;
  }

  /* Étape 1: Première passe pour la découverte IP et la détection de protocoles
   * sur tous les fichiers. */
  fprintf(stderr, "[*] PASS 1: Collecting host and protocol information...\n");
  if (S_ISDIR(path_stat.st_mode)) {
    DIR *d = opendir(source_path);
    if (!d) {
      fprintf(stderr, "Could not open directory %s: %s\n", source_path,
              strerror(errno));
      return -1;
    }
    struct dirent *dir;
    while ((dir = readdir(d)) != NULL) {
      if (dir->d_type == DT_REG && strstr(dir->d_name, ".pcap")) {
        char full_path[1024];
        snprintf(full_path, sizeof(full_path), "%s/%s", source_path,
                 dir->d_name);
        fprintf(stderr, "  Processing %s\n", full_path);
        pass1(full_path);
      }
    }
    closedir(d);
  } else {
    pass1(source_path);
  }

  /* Étape 2: Vérification des adresses de broadcast candidates. */
  fprintf(stderr, "[*] Verify Broadcasts (Negative Filter)\n");
  validate_broadcasts();

  /* Étape 3: Pré-passe pour compter les hôtes par sous-réseau. */
  fprintf(stderr, "[*] Pre-pass: Counting hosts per subnet...\n");
  net24_count_t *net_counts = NULL;
  ipnode_t *n, *nt;
  HASH_ITER(hh, ipnodes, n, nt) {
    int bucket = bucket_id(n->ip);
    if (bucket >= 1 && bucket <= 3) { // Private IP ranges
      uint32_t net24 = n->ip & 0xffffff00;
      net24_count_t *nc;
      HASH_FIND_INT(net_counts, &net24, nc);
      if (!nc) {
        nc = calloc(1, sizeof(net24_count_t));
        nc->net24 = net24;
        HASH_ADD_INT(net_counts, net24, nc);
      }
      nc->count++;
    }
  }

  /* Étape 4: Construction des clusters de sous-réseaux. */
  fprintf(stderr, "[*] PASS 2: Inferring subnets...\n");
  cluster_t *clusters = NULL;
  int cc = 0;
  HASH_ITER(hh, ipnodes, n, nt) {
    cluster_t *c;
    int bucket = bucket_id(n->ip);

    // Ignore IPs that don't belong in a displayable subnet (Noise)
    if (bucket == 6) {
      continue;
    }

    // Determine the key for the cluster (the network address)
    uint32_t key;
    int p_len;
    if (bucket >= 1 && bucket <= 3) { // Private IPs
      uint32_t net24 = n->ip & 0xffffff00;
      net24_count_t *nc;
      HASH_FIND_INT(net_counts, &net24, nc);

      if (nc && nc->count == 1) {
        // Single host in this /24, use classful mask
        if (bucket == 1) { // Class A private (10.0.0.0/8)
          key = n->ip & 0xff000000;
          p_len = 8;
        } else if (bucket == 2) {   // Class B private (172.16.0.0/12)
          key = n->ip & 0xfff00000; /* 172.16.0.0 */
          p_len = 12;
        } else { // Class C private (192.168.0.0/16) -> use /24
          key = net24;
          p_len = 24;
        }
      } else {
        // Multiple hosts in this /24, stick to /24
        key = net24;
        p_len = 24;
      }
    } else if (bucket == 4) { // APIPA -> /16 subnet
      key = 0xa9fe0000;       // 169.254.0.0
      p_len = 16;
    } else if (bucket == 5) { // Multicast -> /4 subnet
      key = 0xe0000000u;
      p_len = 4;
    } else {   // Public IPs (bucket 0) -> one big group
      key = 0; // Special key for all public IPs
      p_len = 0;
    }

    HASH_FIND_INT(clusters, &key, c);
    if (!c) {
      c = calloc(1, sizeof(cluster_t));
      c->net = key;
      c->prefix_len = p_len;
      c->bucket = bucket;
      c->id = cc++;
      if (p_len > 0) {
        c->broadcast = c->net | ~prefix_to_mask_host(p_len);
      } else {
        c->broadcast = 0;
      }
      HASH_ADD_INT(clusters, net, c);
    }

    char buf[64];
    ip_to_str(n->ip, buf, 64);
    c->member_ips = realloc(c->member_ips, (c->count + 1) * sizeof(char *));
    c->member_ips[c->count++] = strdup(buf);
  }

  // Free the temporary counts table
  net24_count_t *nc, *nctmp;
  HASH_ITER(hh, net_counts, nc, nctmp) {
    HASH_DEL(net_counts, nc);
    free(nc);
  }

  /* Étape 7: Finalisation de la détection des routeurs et empreinte d'OS. */
  HASH_ITER(hh, ipnodes, n, nt) {
    host_proto_t *h;
    HASH_FIND_INT(host_proto_table, &n->ip, h);
    const char *os = guess_os_for_ip(n->ip, h ? h->seen_ttl : 0);
    if (os && os[0])
      mac_table_set_ip_os(n->ip, os);
  }
  mac_table_finalize_and_detect_routers(NULL);

  external_hosts_init();

  /* Étape 8: Génération des fichiers de sortie JSON et CSV. */
  FILE *jf = fopen(json_out, "w"), *cf = fopen(csv_out, "w");
  if (!jf || !cf)
    return -1;
  fprintf(cf, "subnet,ip,macs,mac_vendors,router_id,protocols,os\n");
  router_catalog_write_json(routers_out);
  fprintf(jf, "{\n \"subnets\": [\n");
  int fsub = 1;
  cluster_t *c, *ct;
  HASH_ITER(hh, clusters, c, ct) {
    if (c->count == 0)
      continue;

    /* Traitement du cluster externe (Bucket 0) : ajout des IPs à external.csv.
     */
    if (c->bucket == 0) {
      for (uint32_t i = 0; i < c->count; ++i) {
        uint32_t ip;
        str_to_ip(c->member_ips[i], &ip);

        char pbuf[2048] = "";
        host_proto_t *hp;
        HASH_FIND_INT(host_proto_table, &ip, hp);
        if (hp && hp->protos) {
          proto_entry_t *pe;
          int fp = 1;
          for (pe = hp->protos; pe; pe = pe->hh.next) {
            char one[64];
            const char *s = NULL;
            if (pe->kind == 'T')
              s = service_name_for('T', pe->port);
            else if (pe->kind == 'U')
              s = service_name_for('U', pe->port);

            if (pe->kind == 'T')
              snprintf(one, 64, "TCP:%u%s%s%s", pe->port, s ? "(" : "",
                       s ? s : "", s ? ")" : "");
            else if (pe->kind == 'U')
              snprintf(one, 64, "UDP:%u%s%s%s", pe->port, s ? "(" : "",
                       s ? s : "", s ? ")" : "");
            else
              snprintf(one, 64, "ICMP");

            if (!fp)
              strcat(pbuf, ";");
            fp = 0;
            strcat(pbuf, one);
          }
        }
        external_hosts_add(ip, pbuf, "");
      }
      continue;
    }
    char nstr[64];
    ip_to_str(c->net, nstr, 64);

    if (c->count == 1) {
      uint32_t ip;
      str_to_ip(c->member_ips[0], &ip);
      if (is_verified_broadcast(ip))
        continue;
    }

    if (!fsub)
      fprintf(jf, ",\n");
    fsub = 0;
    fprintf(jf,
            "  {\n   \"cidr\": \"%s/%d\",\n   "
            "\"observed_broadcasts\": [",
            nstr, c->prefix_len);
    int fb = 1;
    for (uint32_t i = 0; i < c->count; ++i) {
      uint32_t ip;
      str_to_ip(c->member_ips[i], &ip);
      int is_bcast = 0;
      if ((ip & 0xff) == 255)
        is_bcast = 1;
      if ((ip & 0xffff) == 0xffff && bucket_id(ip) == 3)
        is_bcast = 1;

      if (is_bcast) {
        char b[64];
        ip_to_str(ip, b, 64);
        fprintf(jf, "%s\"%s\"", fb ? "" : ", ", b);
        fb = 0;
      }
    }
    fprintf(jf, "],\n   \"hosts\": [\n");
    int fhost = 1;
    for (uint32_t i = 0; i < c->count; ++i) {
      uint32_t ip;
      str_to_ip(c->member_ips[i], &ip);

      if (c->prefix_len < 32 && ip == c->broadcast)
        continue;
      if ((ip & 0xffff) == 0xffff && bucket_id(ip) == 3)
        continue;

      ip_mac_entry_t *mac_entry = mac_table_get_raw_macs_for_ip(ip);
      const char *r = mac_table_get_router_id_for_ip(ip);

      char pbuf[2048] = "", pjson[4096] = "";
      host_proto_t *hp;

      // Prepare les chaînes de chars MAC et Vendor pour le CSV
      char mac_str_buf[256] = "";
      char vendor_str_buf[512] = "";
      if (mac_entry && mac_entry->count > 0) {
        for (size_t k = 0; k < mac_entry->count; ++k) {
          char one_mac[20];
          mac_to_str(mac_entry->macs[k], one_mac, sizeof(one_mac));
          const char *vendor = oui_vendor_for_mac(mac_entry->macs[k]);
          if (k > 0) {
            strcat(mac_str_buf, ";");
            strcat(vendor_str_buf, ";");
          }
          strcat(mac_str_buf, one_mac);
          strcat(vendor_str_buf, vendor);
        }
      }
      HASH_FIND_INT(host_proto_table, &ip, hp);
      if (hp && hp->protos) {
        proto_entry_t *pe;
        int fp = 1;
        for (pe = hp->protos; pe; pe = pe->hh.next) {
          char one[64];
          const char *s = NULL;
          if (pe->kind == 'T') {
            s = service_name_for('T', pe->port);
            snprintf(one, 64, "TCP:%u%s%s%s", pe->port, s ? "(" : "",
                     s ? s : "", s ? ")" : "");
          } else if (pe->kind == 'U') {
            s = service_name_for('U', pe->port);
            snprintf(one, 64, "UDP:%u%s%s%s", pe->port, s ? "(" : "",
                     s ? s : "", s ? ")" : "");
          } else
            snprintf(one, 64, "ICMP");
          if (!fp) {
            strcat(pbuf, ";");
            strcat(pjson, ", ");
          }
          fp = 0;
          strcat(pbuf, one);
          strcat(pjson, "\"");
          strcat(pjson, one);
          strcat(pjson, "\"");
        }
      }
      host_proto_t *h;
      HASH_FIND_INT(host_proto_table, &ip, h);
      const char *os = guess_os_for_ip(ip, h ? h->seen_ttl : 0);

      if (!fhost)
        fprintf(jf, ",\n");
      fhost = 0;
      fprintf(jf, "    {\n     \"ip\": \"%s\",\n     \"mac_info\": [",
              c->member_ips[i]);
      if (mac_entry && mac_entry->count > 0) {
        for (size_t k = 0; k < mac_entry->count; ++k) {
          char mac_str[20];
          mac_to_str(mac_entry->macs[k], mac_str, sizeof(mac_str));
          const char *vendor = oui_vendor_for_mac(mac_entry->macs[k]);
          fprintf(jf,
                  "%s\n      {\n       \"mac\": \"%s\",\n       \"vendor\": "
                  "\"%s\"\n      }",
                  (k == 0) ? "" : ",", mac_str, vendor);
        }
      }
      fprintf(jf, "\n     ],\n");
      if (r[0])
        fprintf(jf, "     \"router_id\": \"%s\",\n", r);
      fprintf(jf, "     \"protocols\": [%s],\n     \"os\": \"%s\"\n    }",
              pjson, os);
      fprintf(cf, "%s/%d,%s,\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"\n", nstr,
              c->prefix_len, c->member_ips[i], mac_str_buf, vendor_str_buf,
              r ? r : "", pbuf, os);
    }
    fprintf(jf, "\n   ]\n  }");
  }
  fprintf(jf, "\n ]");

  /* Ajout du tableau des hôtes de couche 2 (identifiés par MAC uniquement) à la
   * sortie JSON. */
  fprintf(jf, ",\n \"MAC Identified Hosts\": [\n");
  int first_l2_host = 1;
  seen_mac_entry_t *s, *stmp;
  HASH_ITER(hh, all_seen_macs, s, stmp) {
    if (mac_table_mac_has_ip(s->mac)) {
      continue;
    }

    if (!first_l2_host) {
      fprintf(jf, ",\n");
    }
    first_l2_host = 0;

    char mac_str[32];
    mac_to_str(s->mac, mac_str, sizeof(mac_str));
    const char *vendor = oui_vendor_for_mac(s->mac);

    fprintf(jf,
            "  {\n   \"mac_info\": {\n    \"mac\": \"%s\",\n    \"vendor\": "
            "\"%s\"\n   },\n   \"observed_ether_types\": [",
            mac_str, vendor);

    int first_etype = 1;
    l2_proto_entry_t *p, *ptmp;
    HASH_ITER(hh, s->protocols, p, ptmp) {
      const char *ename = ethertype_name_for(p->etype);
      if (ename) {
        fprintf(jf, "%s\"0x%04x (%s)\"", first_etype ? "" : ", ", p->etype,
                ename);
      } else {
        fprintf(jf, "%s\"0x%04x\"", first_etype ? "" : ", ", p->etype);
      }
      first_etype = 0;
    }
    fprintf(jf, "]\n  }");
  }

  fprintf(jf, "\n ]\n}\n");
  fclose(jf);
  fclose(cf);

  if (external_hosts_export_csv(external_out) != 0) {
    fprintf(stderr, "Error writing external.csv\n");
  }
  external_hosts_free();

  /* Étape 9: Nettoyage de toutes les structures de données allouées. */
  ip_usage_t *u, *uu;
  HASH_ITER(hh, usage_table, u, uu) {
    HASH_DEL(usage_table, u);
    free(u);
  }
  bcast_candidate_t *bc, *bb;
  HASH_ITER(hh, bcast_candidates, bc, bb) {
    HASH_DEL(bcast_candidates, bc);
    free(bc);
  }
  HASH_ITER(hh, clusters, c, ct) {
    for (int i = 0; i < c->count; i++)
      free(c->member_ips[i]);
    free(c->member_ips);
    HASH_DEL(clusters, c);
    free(c);
  }
  HASH_ITER(hh, ipnodes, n, nt) {
    HASH_DEL(ipnodes, n);
    free(n);
  }
  /* Nettoyage pour le suivi des hôtes L2 */
  seen_mac_entry_t *se, *setmp;
  HASH_ITER(hh, all_seen_macs, se, setmp) {
    l2_proto_entry_t *p, *ptmp;
    HASH_ITER(hh, se->protocols, p, ptmp) {
      HASH_DEL(se->protocols, p);
      free(p);
    }
    HASH_DEL(all_seen_macs, se);
    free(se);
  }
  host_proto_t *hp, *hpp;
  HASH_ITER(hh, host_proto_table, hp, hpp) {
    proto_entry_t *pe, *pee;
    HASH_ITER(hh, hp->protos, pe, pee) {
      HASH_DEL(hp->protos, pe);
      free(pe);
    }
    HASH_DEL(host_proto_table, hp);
    free(hp);
  }
  mac_table_free();
  free_service_map();
  os_detect_reset();
  ethertype_map_free();
  oui_db_free();
  return 0;
}
