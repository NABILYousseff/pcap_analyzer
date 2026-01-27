#include "mac_table.h"
#include "uthash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** @brief Table de hachage mappant une adresse MAC à plusieurs adresses IP associées. */
static mac_ip_entry_t *mac_ip_table = NULL;

/** @brief Table de hachage mappant une adresse IP à ses adresses MAC associées. */
static ip_mac_entry_t *ip_mac_table = NULL;

/** @brief Table de hachage mappant une adresse IP à son système d'exploitation détecté. */
static ip_os_entry_t *ip_os_table = NULL;

/** @brief Table de hachage des candidats routeurs avec leurs scores de confiance et compteurs. */
static router_candidate_t *router_candidates = NULL;

/** @brief Table de hachage (dépréciée) pour le suivi de la popularité des requêtes ARP par IP. */
static arp_popularity_t *arp_counts = NULL;

/** @brief Table de hachage mappant une adresse MAC à son nœud Union-Find pour le clustering. */
static mac_node_t *mac_nodes = NULL;

/** @brief Table de hachage mappant une adresse IP à son nœud Union-Find pour le clustering. */
static ip_node2_t *ip_nodes2 = NULL;

/**
 * @brief Structure interne pour représenter un cluster de routeur détecté.
 * Contient le nœud racine de l'Union-Find, l'ID assigné au routeur, et les listes
 * des adresses MAC et IP associées au cluster.
 */
typedef struct router_cluster_internal {
  void *root;                    /**< Pointeur vers la racine du nœud Union-Find */
  char router_id[16];            /**< Identifiant assigné au routeur (ex. : "Router01") */
  unsigned char (*macs)[6];      /**< Tableau alloué dynamiquement des adresses MAC */
  size_t mac_count, mac_cap;     /**< Nombre courant et capacité du tableau macs */
  uint32_t *ips;                 /**< Tableau alloué dynamiquement des adresses IP */
  size_t ip_count, ip_cap;       /**< Nombre courant et capacité du tableau ips */
  UT_hash_handle hh;             /**< Gestionnaire UTHash pour la table de hachage */
} router_cluster_internal_t;

/** @brief Table de hachage des clusters de routeurs détectés, indexée par racine Union-Find. */
static router_cluster_internal_t *router_clusters = NULL;

/**
 * @brief Structure interne pour mapper rapidement une adresse IP à l'ID de son routeur associé.
 * Utilisée pour les requêtes rapides de l'ID routeur pour une IP donnée.
 */
typedef struct ip_router_map {
  uint32_t ip;                   /**< Adresse IP (clé) */
  char router_id[16];            /**< ID du routeur auquel cette IP est associée */
  UT_hash_handle hh;             /**< Gestionnaire UTHash pour la table de hachage */
} ip_router_map_t;

/** @brief Table de hachage mappant une adresse IP à son ID routeur associé pour accès rapide. */
static ip_router_map_t *ip_router_map = NULL;


static int mac_equal(const unsigned char a[6], const unsigned char b[6]) {
  return memcmp(a, b, 6) == 0;
}
static uf_node_t *uf_node_new(void) {
  uf_node_t *n = calloc(1, sizeof(uf_node_t));
  n->parent = n;
  return n;
}
static uf_node_t *uf_find(uf_node_t *x) {
  if (x->parent != x)
    x->parent = uf_find(x->parent);
  return x->parent;
}
static void uf_union(uf_node_t *a, uf_node_t *b) {
  uf_node_t *ra = uf_find(a), *rb = uf_find(b);
  if (ra != rb) {
    if (ra->rank < rb->rank) {
      ra->parent = rb;
      rb->candidate |= ra->candidate;
    } else if (ra->rank > rb->rank) {
      rb->parent = ra;
      ra->candidate |= rb->candidate;
    } else {
      rb->parent = ra;
      ra->rank++;
      ra->candidate |= rb->candidate;
    }
  }
}

/** @brief Utilitaire pour détecter les adresses IP APIPA (Lien-Local) (169.254.0.0/16). */
static int is_apipa_ip(uint32_t ip) {
  /* 169.254.0.0/16 => 0xA9FE.... */
  return (ip & 0xffff0000) == 0xa9fe0000;
}

/** @brief Obtient ou crée un nœud Union-Find pour une adresse MAC donnée. */
static uf_node_t *get_uf_for_mac(const unsigned char mac[6]) {
  mac_node_t *mn;
  HASH_FIND(hh, mac_nodes, mac, 6, mn);
  if (!mn) {
    mn = calloc(1, sizeof(mac_node_t));
    memcpy(mn->mac, mac, 6);
    mn->uf = uf_node_new();
    HASH_ADD(hh, mac_nodes, mac, 6, mn);
  }
  return mn->uf;
}

/** @brief Obtient ou crée un nœud Union-Find pour une adresse IP donnée. */
static uf_node_t *get_uf_for_ip(uint32_t ip) {
  ip_node2_t *in;
  HASH_FIND_INT(ip_nodes2, &ip, in);
  if (!in) {
    in = calloc(1, sizeof(ip_node2_t));
    in->ip = ip;
    in->uf = uf_node_new();
    HASH_ADD_INT(ip_nodes2, ip, in);
  }
  return in->uf;
}

/**
 * @brief Détermine si le trafic est probablement routé en se basant sur son TTL.
 * Les paquets provenant du sous-réseau local ont généralement des TTL de 64, 128 ou 255.
 * Une valeur différente suggère que le paquet a traversé au moins un routeur.
 * Les TTL de 1 ou moins sont ignorés car ils correspondent souvent à des protocoles de découverte locale.
 */
static int is_routed_traffic(uint8_t ttl) {
  if (ttl == 64 || ttl == 128 || ttl == 255)
    return 0;
  if (ttl <= 1)
    return 0;
  return 1;
}

/* ========================================================================== */
/* == Implémentation de l'API Publique                                     == */
/* ========================================================================== */

void mac_table_report_router(const unsigned char *mac) {
  if (!mac)
    return;
  router_candidate_t *rc;
  HASH_FIND(hh, router_candidates, mac, 6, rc);
  if (!rc) {
    rc = calloc(1, sizeof(router_candidate_t));
    memcpy(rc->mac, mac, 6);
    HASH_ADD(hh, router_candidates, mac, 6, rc);
  }
  /* Augmente considérablement la confiance pour le trafic de passerelle */
  rc->confidence_score += 10;
}

void mac_table_add(uint32_t ip, const mac_t *mac, uint8_t ttl) {
  if (!mac)
    return;
  if (is_routed_traffic(ttl)) {
    router_candidate_t *rc;
    HASH_FIND(hh, router_candidates, mac->addr, 6, rc);
    if (!rc) {
      rc = calloc(1, sizeof(router_candidate_t));
      memcpy(rc->mac, mac->addr, 6);
      HASH_ADD(hh, router_candidates, mac, 6, rc);
    }
    rc->seen_count++;
    return;
  }
  mac_ip_entry_t *me;
  HASH_FIND(hh, mac_ip_table, mac->addr, 6, me);
  if (!me) {
    me = calloc(1, sizeof(mac_ip_entry_t));
    memcpy(me->mac, mac->addr, 6);
    HASH_ADD(hh, mac_ip_table, mac, 6, me);
  }
  int exists = 0;
  for (size_t i = 0; i < me->count; ++i)
    if (me->ips[i] == ip) {
      exists = 1;
      break;
    }
  if (!exists) {
    if (me->count == me->cap) {
      me->cap = (me->cap == 0) ? 4 : me->cap * 2;
      me->ips = realloc(me->ips, me->cap * sizeof(uint32_t));
    }
    me->ips[me->count++] = ip;
  }
  ip_mac_entry_t *ie;
  HASH_FIND_INT(ip_mac_table, &ip, ie);
  if (!ie) {
    ie = calloc(1, sizeof(ip_mac_entry_t));
    ie->ip = ip;
    HASH_ADD_INT(ip_mac_table, ip, ie);
  }
  exists = 0;
  for (size_t i = 0; i < ie->count; ++i)
    if (mac_equal(ie->macs[i], mac->addr)) {
      exists = 1;
      break;
    }
  if (!exists) {
    if (ie->count == ie->cap) {
      ie->cap = (ie->cap == 0) ? 2 : ie->cap * 2;
      ie->macs = realloc(ie->macs, ie->cap * sizeof(unsigned char[6]));
    }
    memcpy(ie->macs[ie->count++], mac->addr, 6);
  }
}
void mac_table_report_arp_request(uint32_t target_ip) {
  arp_popularity_t *p;
  HASH_FIND_INT(arp_counts, &target_ip, p);
  if (!p) {
    p = calloc(1, sizeof(arp_popularity_t));
    p->ip = target_ip;
    HASH_ADD_INT(arp_counts, ip, p);
  }
  p->requests++;
}
void mac_table_set_ip_os(uint32_t ip, const char *os_str) {
  if (!os_str)
    return;
  ip_os_entry_t *e;
  HASH_FIND_INT(ip_os_table, &ip, e);
  if (!e) {
    e = calloc(1, sizeof(ip_os_entry_t));
    e->ip = ip;
    HASH_ADD_INT(ip_os_table, ip, e);
  }
  strncpy(e->os, os_str, 31);
  e->os[31] = '\0';
}

/** @brief Ajoute une adresse MAC à un cluster de routeurs, en évitant les doublons. */
static void add_mac_to_cluster(router_cluster_internal_t *c,
                               const unsigned char mac[6]) {
  for (size_t i = 0; i < c->mac_count; ++i)
    if (memcmp(c->macs[i], mac, 6) == 0)
      return;
  if (c->mac_count == c->mac_cap) {
    c->mac_cap = (c->mac_cap == 0) ? 4 : c->mac_cap * 2;
    c->macs = realloc(c->macs, c->mac_cap * sizeof(unsigned char[6]));
  }
  memcpy(c->macs[c->mac_count++], mac, 6);
}

/** @brief Adds an IP address to a router cluster, avoiding duplicates. */
static void add_ip_to_cluster(router_cluster_internal_t *c, uint32_t ip) {
  for (size_t i = 0; i < c->ip_count; ++i)
    if (c->ips[i] == ip)
      return;
  if (c->ip_count == c->ip_cap) {
    c->ip_cap = (c->ip_cap == 0) ? 4 : c->ip_cap * 2;
    c->ips = realloc(c->ips, c->ip_cap * sizeof(uint32_t));
  }
  c->ips[c->ip_count++] = ip;
}

/**
 * @brief Analyse les données collectées pour identifier, regrouper et finaliser les routeurs.
 *
 * C'est le moteur logique principal de la mac_table. Il fonctionne en plusieurs étapes :
 * 1. **Identifier les Candidats**: Il parcourt toutes les données MAC-IP collectées
 *    et marque les MAC de routeurs potentiels en se basant sur trois heuristiques clés :
 *    a) **Cardinalité**: Une MAC associée à plusieurs IP est un candidat solide.
 *    b) **Trafic de Passerelle**: Une MAC vue en train de transférer du trafic entre des réseaux
 *       privés et publics reçoit un score de confiance élevé.
 *    c) **Analyse TTL**: Une MAC vue avec des TTL non standards est également un candidat.
 *    Une exclusion importante est faite pour les appareils associés uniquement à des
 *    adresses APIPA pour éviter de les identifier à tort comme des routeurs.
 *
 * 2. **Nettoyer les Hôtes**: Il affine les correspondances IP-MAC pour les hôtes multi-domiciliés.
 *    Si une IP d'hôte est associée à la fois à une MAC normale et à une MAC de routeur, la
 *    MAC du routeur est retirée de la liste de cet hôte pour améliorer la précision.
 *
 * 3. **Regrouper les Routeurs**: En utilisant une structure de données Union-Find, il regroupe
 *    les MAC de routeurs apparentées et leurs IP associées en clusters distincts.
 *
 * 4. **Exporter et Assigner les ID**: Il convertit les ensembles Union-Find internes en
 *    structures finales `router_cluster`, assigne des ID uniques (par ex., "Router01"),
 *    et construit une table de correspondance finale IP-vers-RouterID pour des recherches rapides.
 */

void mac_table_finalize_and_detect_routers(
    int (*subnet_id_for_ip)(uint32_t ip)) {
  (void)subnet_id_for_ip;

  /* Étape 1 : Identifier les candidats routeurs en fonction de la cardinalité (une MAC pour plusieurs IP). */
  mac_ip_entry_t *me, *met;
  HASH_ITER(hh, mac_ip_table, me, met) {
    if (me->count > 1) {
      /* Promouvoir au statut de candidat, mais seulement s'il est associé à au moins une IP non-APIPA. */
      int has_non_apipa = 0;
      for (size_t i = 0; i < me->count; i++) {
        if (!is_apipa_ip(me->ips[i])) {
          has_non_apipa = 1;
          break;
        }
      }

      if (has_non_apipa) {
        uf_node_t *uf_mac = get_uf_for_mac(me->mac);
        uf_mac->candidate = 1;
      }
    }
  }

  /* Étape 2 : Promouvoir les candidats à partir du trafic de passerelle et de l'analyse TTL. */
  router_candidate_t *rc, *rctmp;
  HASH_ITER(hh, router_candidates, rc, rctmp) {
    if (rc->confidence_score >= 10 || rc->seen_count > 1) {

      /* Vérifier si ce candidat est principalement associé à des adresses IP APIPA. */
      int is_apipa = 0;
      mac_ip_entry_t *check_me;
      HASH_FIND(hh, mac_ip_table, rc->mac, 6, check_me);
      if (check_me) {
        for (size_t i = 0; i < check_me->count; ++i) {
          if (is_apipa_ip(check_me->ips[i])) {
            is_apipa = 1;
            break;
          }
        }
      }

      if (!is_apipa) {
        uf_node_t *uf_mac = get_uf_for_mac(rc->mac);
        uf_mac->candidate = 1;
      }
    }
  }

  /* Étape 2.5 : Regrouper les candidats routeurs par similarité de MAC (5.5 premiers octets). */
  /* Cela permet de fusionner les interfaces d'un même routeur physique. */
  typedef struct mac_prefix_group {
    unsigned char prefix[6];
    uf_node_t *rep_uf;
    UT_hash_handle hh;
  } mac_prefix_group_t;
  mac_prefix_group_t *mac_groups = NULL;

  mac_node_t *mn, *mntmp;
  HASH_ITER(hh, mac_nodes, mn, mntmp) {
    if (!mn->uf->candidate)
      continue;

    mac_prefix_group_t *group;
    unsigned char prefix_key[6];
    memcpy(prefix_key, mn->mac, 5);
    prefix_key[5] = mn->mac[5] & 0xF0;

    HASH_FIND(hh, mac_groups, prefix_key, 6, group);
    if (!group) {
      group = calloc(1, sizeof(mac_prefix_group_t));
      memcpy(group->prefix, prefix_key, 6);
      group->rep_uf = mn->uf;
      HASH_ADD(hh, mac_groups, prefix, 6, group);
    } else {
      uf_union(group->rep_uf, mn->uf);
    }
  }
  mac_prefix_group_t *g, *gtmp;
  HASH_ITER(hh, mac_groups, g, gtmp) { HASH_DEL(mac_groups, g); free(g); }

  ip_mac_entry_t *ie, *iet;
  HASH_ITER(hh, ip_mac_table, ie, iet) {
    if (ie->count <= 1)
      continue;
    int has_router = 0, has_normal = 0;
    for (size_t i = 0; i < ie->count; ++i) {
      uf_node_t *uf = get_uf_for_mac(ie->macs[i]);
      if (uf->candidate)
        has_router = 1;
      else
        has_normal = 1;
    }
    if (has_router && has_normal) {
      size_t write = 0;
      for (size_t read = 0; read < ie->count; ++read) {
        uf_node_t *uf = get_uf_for_mac(ie->macs[read]);
        if (!uf->candidate) {
          if (write != read)
            memcpy(ie->macs[write], ie->macs[read], 6);
          write++;
        }
      }
      ie->count = write;
    }
  }

  /* Étape 3 : Regrouper les MAC de routeurs avec leurs IP associées en utilisant Union-Find. */
  HASH_ITER(hh, mac_ip_table, me, met) {
    uf_node_t *uf_mac = get_uf_for_mac(me->mac);
    if (uf_mac->candidate) {
      for (size_t i = 0; i < me->count; ++i) {
        ip_mac_entry_t *check_ie;
        HASH_FIND_INT(ip_mac_table, &me->ips[i], check_ie);
        int linked = 0;
        if (check_ie) {
          for (size_t k = 0; k < check_ie->count; ++k)
            if (memcmp(check_ie->macs[k], me->mac, 6) == 0)
              linked = 1;
        }
        if (linked)
          uf_union(uf_mac, get_uf_for_ip(me->ips[i]));
      }
    }
  }

  /* Étape 4 : Construire les structures de données de cluster à partir des ensembles Union-Find. */
  router_cluster_internal_t *clusters = NULL;
  mac_node_t *mnt;
  HASH_ITER(hh, mac_nodes, mn, mnt) {
    uf_node_t *root = uf_find(mn->uf);
    if (!root->candidate)
      continue;
    router_cluster_internal_t *cl;
    HASH_FIND_PTR(clusters, &root, cl);
    if (!cl) {
      cl = calloc(1, sizeof(router_cluster_internal_t));
      cl->root = root;
      HASH_ADD_PTR(clusters, root, cl);
    }
    add_mac_to_cluster(cl, mn->mac);
  }
  ip_node2_t *in, *intmp;
  HASH_ITER(hh, ip_nodes2, in, intmp) {
    uf_node_t *root = uf_find(in->uf);
    if (!root->candidate)
      continue;
    router_cluster_internal_t *cl;
    HASH_FIND_PTR(clusters, &root, cl);
    if (!cl) {
      cl = calloc(1, sizeof(router_cluster_internal_t));
      cl->root = root;
      HASH_ADD_PTR(clusters, root, cl);
    }
    add_ip_to_cluster(cl, in->ip);
  }

  /* Étape 5 : Assigner les ID de routeur finaux et créer une carte pour les recherches rapides IP vers ID de routeur. */
  int router_counter = 1;
  router_cluster_internal_t *cl, *cltmp;
  HASH_ITER(hh, clusters, cl, cltmp) {
    if (cl->ip_count == 0)
      continue;
    snprintf(cl->router_id, sizeof(cl->router_id), "Router%02d",
             router_counter++);
    for (size_t i = 0; i < cl->ip_count; ++i) {
      uint32_t ip = cl->ips[i];
      ip_router_map_t *rm;
      HASH_FIND_INT(ip_router_map, &ip, rm);
      if (!rm) {
        rm = calloc(1, sizeof(ip_router_map_t));
        rm->ip = ip;
        strncpy(rm->router_id, cl->router_id, 15);
        HASH_ADD_INT(ip_router_map, ip, rm);
      }
    }
  }
  router_clusters = clusters;

  /* Nettoyage */
  HASH_ITER(hh, mac_nodes, mn, mnt) {
    HASH_DEL(mac_nodes, mn);
    free(mn->uf);
    free(mn);
  }
  HASH_ITER(hh, ip_nodes2, in, intmp) {
    HASH_DEL(ip_nodes2, in);
    free(in);
  }
}

/* ========================================================================== */
/* == Fonctions de Requête et de Nettoyage                                 == */
/* ========================================================================== */

static char macs_buf[256];
static char router_buf[32];
const char *mac_table_get_macs_for_ip(uint32_t ip) {
  ip_mac_entry_t *ie;
  HASH_FIND_INT(ip_mac_table, &ip, ie);
  macs_buf[0] = '\0';
  if (!ie || ie->count == 0)
    return macs_buf;
  for (size_t i = 0; i < ie->count; ++i) {
    char one[32];
    snprintf(one, sizeof(one), "%02x:%02x:%02x:%02x:%02x:%02x", ie->macs[i][0],
             ie->macs[i][1], ie->macs[i][2], ie->macs[i][3], ie->macs[i][4],
             ie->macs[i][5]);
    if (i > 0)
      strncat(macs_buf, ";", 255 - strlen(macs_buf));
    strncat(macs_buf, one, 255 - strlen(macs_buf));
  }
  return macs_buf;
}

ip_mac_entry_t *mac_table_get_raw_macs_for_ip(uint32_t ip) {
  ip_mac_entry_t *ie;
  HASH_FIND_INT(ip_mac_table, &ip, ie);
  return ie;
}
const char *mac_table_get_router_id_for_ip(uint32_t ip) {
  ip_router_map_t *rm;
  router_buf[0] = '\0';
  HASH_FIND_INT(ip_router_map, &ip, rm);
  if (!rm)
    return router_buf;
  return rm->router_id;
}

/**
 * @brief Convertit une structure de cluster de routeur interne en une structure publique.
 * C'est une partie cruciale de l'abstraction, cachant les détails internes comme
 * les pointeurs et les gestionnaires de hachage de l'API publique.
 */
static router_cluster_t *convert_internal(router_cluster_internal_t *in) {
  // Retourne NULL si la structure interne est NULL, pour éviter les plantages.
  if (!in) {
    return NULL;
  }

  static router_cluster_t out;
  memcpy(out.router_id, in->router_id, sizeof(out.router_id));
  out.macs = in->macs;
  out.mac_count = in->mac_count;
  out.ips = in->ips;
  out.ip_count = in->ip_count;
  return &out;
}

int mac_table_mac_has_ip(const unsigned char mac[6]) {
  mac_ip_entry_t *me;
  HASH_FIND(hh, mac_ip_table, mac, 6, me);
  return (me != NULL && me->count > 0);
}

router_cluster_t *mac_table_router_first(router_cluster_iter_t *it) {
  it->ptr = router_clusters;
  return it->ptr ? convert_internal(it->ptr) : NULL;
}
router_cluster_t *mac_table_router_next(router_cluster_iter_t *it) {
  if (!it->ptr)
    return NULL;
  router_cluster_internal_t *c = it->ptr;
  c = c->hh.next;
  it->ptr = c;
  return c ? convert_internal(c) : NULL;
}

void mac_table_free(void) {
  mac_ip_entry_t *me, *met;
  HASH_ITER(hh, mac_ip_table, me, met) {
    HASH_DEL(mac_ip_table, me);
    free(me->ips);
    free(me);
  }
  ip_mac_entry_t *ie, *iet;
  HASH_ITER(hh, ip_mac_table, ie, iet) {
    HASH_DEL(ip_mac_table, ie);
    free(ie->macs);
    free(ie);
  }
  router_cluster_internal_t *cl, *cltmp;
  HASH_ITER(hh, router_clusters, cl, cltmp) {
    HASH_DEL(router_clusters, cl);
    free(cl->macs);
    free(cl->ips);
    free(cl);
  }
  ip_router_map_t *rm, *rmt;
  HASH_ITER(hh, ip_router_map, rm, rmt) {
    HASH_DEL(ip_router_map, rm);
    free(rm);
  }
  ip_os_entry_t *oe, *oet;
  HASH_ITER(hh, ip_os_table, oe, oet) {
    HASH_DEL(ip_os_table, oe);
    free(oe);
  }
  router_candidate_t *rc, *rctmp;
  HASH_ITER(hh, router_candidates, rc, rctmp) {
    HASH_DEL(router_candidates, rc);
    free(rc);
  }
  arp_popularity_t *ap, *apt;
  HASH_ITER(hh, arp_counts, ap, apt) {
    HASH_DEL(arp_counts, ap);
    free(ap);
  }
  mac_nodes = NULL;
  ip_nodes2 = NULL;
}
