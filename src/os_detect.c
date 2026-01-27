#include "os_detect.h"
#include "uthash.h"
#include <string.h>

/* Types d'options TCP */
#define TCP_OPT_KIND_EOL 0
#define TCP_OPT_KIND_NOP 1
#define TCP_OPT_KIND_MSS 2
#define TCP_OPT_KIND_WS 3
#define TCP_OPT_KIND_SACK_PERM 4
#define TCP_OPT_KIND_SACK 5
#define TCP_OPT_KIND_TS 8

/* Empreinte très légère de style p0f :
 * - TTL
 * - Taille de la fenêtre TCP
 * - Ordre des options TCP
 */

typedef struct os_fp {
  uint32_t ip;  /* clé */
  uint8_t ttl;  /* dernier TTL du SYN */
  uint16_t win; /* taille de la fenêtre du SYN */
  uint8_t
      opts[16]; /* séquence des types d'options (2=MSS,3=WS,4=SACK,8=TS,1=NOP) */
  int opt_len;
  int seen_syn;
  UT_hash_handle hh;
} os_fp_t;

static os_fp_t *fp_table = NULL;

static os_fp_t *os_fp_get(uint32_t ip) {
  os_fp_t *fp;
  HASH_FIND_INT(fp_table, &ip, fp);
  if (!fp) {
    fp = (os_fp_t *)calloc(1, sizeof(os_fp_t));
    fp->ip = ip;
    fp->ttl = 0;
    fp->win = 0;
    fp->opt_len = 0;
    fp->seen_syn = 0;
    HASH_ADD_INT(fp_table, ip, fp);
  }
  return fp;
}

void os_detect_on_tcp_syn(uint32_t ip, uint8_t ttl, uint16_t win,
                          const uint8_t *opts, int opt_len) {
  os_fp_t *fp = os_fp_get(ip);
  /* Ne conserver que la première signature SYN que nous voyons (moins de bruit) */
  if (fp->seen_syn)
    return;

  fp->seen_syn = 1;
  fp->ttl = ttl;
  fp->win = win;

  if (opt_len > (int)sizeof(fp->opts))
    opt_len = (int)sizeof(fp->opts);

  if (opts && opt_len > 0) {
    memcpy(fp->opts, opts, opt_len);
    fp->opt_len = opt_len;
  }
}

/* Fonctions utilitaires pour reconnaître les motifs */

/* Vérifie si la valeur est proche d'une référence avec une marge +/- */
static int near(uint8_t v, uint8_t ref, uint8_t margin) {
  return (v >= (uint8_t)(ref - margin) && v <= (uint8_t)(ref + margin));
}

/* Vérifie si la fenêtre est dans un petit ensemble typique pour un OS */
static int win_in_set(uint16_t win, const uint16_t *vals, size_t n) {
  for (size_t i = 0; i < n; ++i)
    if (win == vals[i])
      return 1;
  return 0;
}

/* Trouve la première occurrence d'un type d'option dans le motif, ou -1 */
static int find_opt_kind(const uint8_t *opts, int len, uint8_t kind) {
  for (int i = 0; i < len; ++i)
    if (opts[i] == kind)
      return i;
  return -1;
}

/* Décide de l'OS en utilisant le TTL + la fenêtre + l'ordre des options */
const char *guess_os_for_ip(uint32_t ip, uint8_t fallback_ttl) {
  (void)ip; /* utilisé uniquement comme clé ; le contenu est dans fp_table */

  int score_win = 0;  
  int score_lin = 0;
  int score_mac = 0;
  int score_emb = 0;

  os_fp_t *fp;
  HASH_FIND_INT(fp_table, &ip, fp);

  uint8_t ttl = fallback_ttl;
  uint16_t win = 0;
  const uint8_t *opts = NULL;
  int opt_len = 0;

  if (fp && fp->seen_syn) {
    ttl = (fp->ttl != 0) ? fp->ttl : ttl;
    win = fp->win;
    opts = fp->opts;
    opt_len = fp->opt_len;
  }

  /* --- Heuristique TTL --- */
  if (ttl != 0) {
    if (near(ttl, 128, 8)) {
      score_win += 3;
    } else if (near(ttl, 64, 8)) {
      /* pourrait être Linux ou Mac/BSD */
      score_lin += 2;
      score_mac += 2;
    } else if (ttl >= 240) {
      score_emb += 3;
    }
  }

  /* --- Heuristique de la taille de la fenêtre --- */
  if (win != 0) {
    static const uint16_t win_win_vals[] = {8192, 64240, 65535};
    static const uint16_t win_lin_vals[] = {5840, 14600, 29200};
    static const uint16_t win_mac_vals[] = {65535};
    static const uint16_t win_emb_vals[] = {4128};

    if (win_in_set(win, win_win_vals,
                   sizeof(win_win_vals) / sizeof(win_win_vals[0])))
      score_win += 2;
    if (win_in_set(win, win_lin_vals,
                   sizeof(win_lin_vals) / sizeof(win_lin_vals[0])))
      score_lin += 2;
    if (win_in_set(win, win_mac_vals,
                   sizeof(win_mac_vals) / sizeof(win_mac_vals[0])))
      score_mac += 2;
    if (win_in_set(win, win_emb_vals,
                   sizeof(win_emb_vals) / sizeof(win_emb_vals[0])))
      score_emb += 2;
  }

  /* --- Heuristique de l'ordre des options TCP ---
   *  Nous examinons la présence et l'ordre relatif de :
   *   - MSS (2)
   *   - WS  (3)
   *   - SACK autorisé (4)
   *   - TS  (8)
   *
   *  Modèle très approximatif :
   *   - Windows : WS apparaît avant SACK/TS
   *   - Linux : SACK apparaît avant WS, TS présent
   *   - Mac/BSD : WS avec NOP autour, SACK+TS, TTL=64
   *   - Embarqué : Seulement MSS ou liste très courte
   */
  if (opts && opt_len > 0) {
    int p_mss = find_opt_kind(opts, opt_len, TCP_OPT_KIND_MSS);
    int p_ws = find_opt_kind(opts, opt_len, TCP_OPT_KIND_WS);
    int p_sack = find_opt_kind(opts, opt_len, TCP_OPT_KIND_SACK_PERM);
    int p_ts = find_opt_kind(opts, opt_len, TCP_OPT_KIND_TS);

    int num_real = 0;
    for (int i = 0; i < opt_len; ++i)
      if (opts[i] == TCP_OPT_KIND_MSS || opts[i] == TCP_OPT_KIND_WS ||
          opts[i] == TCP_OPT_KIND_SACK_PERM || opts[i] == TCP_OPT_KIND_TS)
        num_real++;

    /* Options minimales -> type embarqué/routeur */
    if (num_real == 1 && p_mss >= 0) {
      score_emb += 2;
    }

    if (p_mss >= 0 && p_ws >= 0 && p_sack >= 0 && p_ts >= 0) {
      /* Les quatre sont présents – l'ordre compte */
      if (p_ws < p_sack && p_sack <= p_ts) {
        /* WS au début, puis SACK, puis TS => type Windows */
        score_win += 5;
      } else if (p_sack < p_ts && (p_ws < 0 || p_ws > p_ts)) {
        /* SACK puis TS, WS plus tard ou absent => type Linux */
        score_lin += 5;
      } else {
        /* Si TTL 64 et cette forme : peut être Mac/BSD */
        if (near(ttl, 64, 8))
          score_mac += 3;
      }
    } else if (p_mss >= 0 && p_sack >= 0 && p_ts >= 0 && p_ws < 0) {
      /* MSS + SACK + TS, sans WS – souvent Linux */
      score_lin += 3;
    }
  }

  /* ---- choisir la meilleure famille d'OS ---- */

  int max_score = score_win;
  const char *best = "windows";

  if (score_lin > max_score) {
    max_score = score_lin;
    best = "linux";
  }
  if (score_mac > max_score) {
    max_score = score_mac;
    best = "macos/bsd";
  }
  if (score_emb > max_score) {
    max_score = score_emb;
    best = "router/embedded";
  }

  /* si tout est faible/bruyant, se rabattre sur le TTL seul ou inconnu */
  if (max_score <= 2) {
    /* repli sur le TTL seul */
    if (near(ttl, 128, 8))
      return "windows";
    if (near(ttl, 64, 8))
      return "linux";
    if (ttl >= 240)
      return "router/embedded";
    return "unknown";
  }

  return best;
}

void os_detect_reset(void) {
  os_fp_t *fp, *tmp;
  HASH_ITER(hh, fp_table, fp, tmp) {
    HASH_DEL(fp_table, fp);
    free(fp);
  }
}
