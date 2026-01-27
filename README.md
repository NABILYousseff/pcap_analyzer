# Documentation Technique : Nexalto Network Analyzer

## 1. Présentation du Projet

**Nexalto Network Analyzer** est un outil d'analyse réseau passif (hors ligne) haute performance, développé en C. Il est conçu pour cartographier des réseaux informatiques (IT) et industriels à partir de fichiers de capture `PCAP`.

L'outil identifie les sous-réseaux, catalogue les actifs (hôtes), réalise l'empreinte des systèmes d'exploitation (OS fingerprinting) et infère intelligemment la topologie du réseau (détection des routeurs/passerelles), tout en filtrant les "bruits" réseau courants comme le trafic APIPA ou Multicast.

---

## 2. Architecture du Projet

Le projet suit une structure de développement C standard :

* **`bin/`** : Contient l'exécutable final (`nexalto-analyzer`).
* **`build/`** : Contient les fichiers objets intermédiaires (`.o`) générés lors de la compilation.
* **`data/`** : Fichiers de configuration (ex: `services.txt` pour le mappage des ports).
* **`include/`** : Fichiers d'en-tête (`.h`) définissant les interfaces publiques des modules.
* **`src/`** : Code source (`.c`) implémentant la logique métier.
* **`Makefile`** : Script d'automatisation de la compilation.

---

## 3. Modules Principaux & Logique Métier

### A. L'Orchestrateur (`src/analyzer.c`)
Ce module est le cœur de l'analyse. Il orchestre le traitement des fichiers PCAP en plusieurs étapes séquentielles pour construire une vue cohérente du réseau.

1.  **Passe 1 : Découverte et Collecte (Fonction `pass1`)**
    *   **Analyse de Paquets :** Cette première passe itère sur chaque paquet du fichier de capture. Elle se concentre sur les en-têtes Ethernet et IP pour collecter des informations brutes.
    *   **Identification des Hôtes :** Toutes les adresses IP source (`sip`) et destination (`dip`) jugées "intéressantes" (via `is_interesting_ip`) sont enregistrées dans la table `ipnodes`. Les IP sources sont spécifiquement marquées comme des hôtes actifs via `mark_source()`.
    *   **Détection des Protocoles :** Pour chaque paquet IP, le module analyse les protocoles de couche 4 (TCP, UDP, ICMP) et stocke les informations (type de protocole, port) dans la table `host_proto_table` pour chaque IP source.
    *   **Logique de "Bucket" (Cloisonnement) :** La fonction `bucket_id()` est fondamentale. Elle catégorise chaque adresse IP dans des "seaux" prédéfinis :
        *   `0`: IP Publique (Internet)
        *   `1-3`: IP Privées (RFC1918)
        *   `4`: APIPA (169.254.x.x)
        *   `5`: Multicast (224.0.0.0/4)
        *   `6`: Bruit (Loopback, Broadcast global, etc.)
    *   **Candidats Routeurs :** Cette catégorisation est cruciale pour la détection de routeurs. Lorsqu'un paquet transite entre des buckets différents (ex: Privé -> Public), la MAC correspondante (destination dans ce cas) est signalée comme un candidat routeur potentiel via `mac_table_report_router()`.

2.  **Inférence des Sous-réseaux (Fonction `run_analysis`)**
    *   Après la collecte, l'analyseur regroupe les hôtes en sous-réseaux.
    *   **Comptage par /24 :** Une pré-passe compte le nombre d'hôtes vérifiés dans chaque sous-réseau /24 privé.
    *   **Heuristique de Masque :**
        *   Si un sous-réseau /24 ne contient qu'un seul hôte, l'outil suppose une configuration réseau plus large et applique le masque de classe RFC1918 correspondant (ex: `/8` pour `10.x.x.x`).
        *   Si plusieurs hôtes sont présents, il conserve un masque plus strict de `/24`, considérant qu'il s'agit d'un segment réseau dense.
    *   Les IPs publiques, APIPA et Multicast sont regroupées dans leurs propres clusters globaux.

### B. Moteur de Topologie & Détection de Routeurs (`src/mac_table.c`)
Ce module gère l'état du matériel réseau (adresses MAC) et implémente la logique de détection de routeurs.

1.  **Collecte des Associations IP-MAC :** Durant la `pass1` de l'analyseur, chaque association IP source <-> MAC source est enregistrée via `mac_table_add()`.

2.  **Finalisation et Détection (Fonction `mac_table_finalize_and_detect_routers`)**
    *   **Identification des Candidats :** Une MAC est marquée comme "candidate" à être un routeur si elle respecte l'une des heuristiques suivantes :
        *   **Trafic de Passerelle :** A été vue transférant du trafic entre des "buckets" (ex: privé <-> public).
        *   **Haute Cardinalité :** Est associée à de multiples adresses IP.
        *   **Analyse TTL :** A été vue émettant du trafic avec un TTL non standard (différent de 64, 128, 255), ce qui suggère un routage. Les paquets avec `TTL <= 1` sont ignorés pour éviter les faux positifs liés aux protocoles de découverte locale.
    *   **Le "Veto APIPA" :** Une sécurité cruciale (`is_apipa_ip()`) empêche une MAC associée *uniquement* à des adresses Link-Local (`169.254.x.x`) d'être promue au rang de routeur.
    *   **Clustering par Union-Find :** Le cœur de la détection de routeurs repose sur un algorithme Union-Find.
        *   Les MACs candidates et les IPs qui leur sont associées sont placées dans des ensembles.
        *   La fonction `uf_union()` fusionne les ensembles qui partagent des éléments communs. Par exemple, si MAC_A est liée à IP_1 et IP_1 est liée à MAC_B, alors MAC_A et MAC_B sont regroupées dans le même cluster de routeur.
        *   Une heuristique supplémentaire regroupe les MACs qui partagent les mêmes 5.5 premiers octets, permettant de fusionner les interfaces d'un même équipement physique.
    *   **Assignation des ID :** Chaque cluster finalisé se voit attribuer un identifiant unique (ex: `Router01`), et une table de correspondance `ip_router_map` est générée pour des recherches rapides.

### C. Gestion des Hôtes Externes (`src/external_ip.c`)
Ce module gère l'inventaire des appareils situés en dehors des réseaux privés analysés.

*   **Collecte :** Il reçoit les adresses IP classées dans le "Bucket 0" (Internet Public) par `analyzer.c`.
*   **Agrégation des Protocoles :** La fonction `external_hosts_add()` agrège intelligemment les services vus pour une même IP externe, évitant les doublons dans la sortie.
*   **Séparation Logique :** En isolant ces hôtes, l'outil préserve la clarté et la pertinence de la cartographie des sous-réseaux internes.
*   **Export :** La liste des hôtes externes et de leurs protocoles est exportée vers le fichier `external_hosts.csv`.

### D. Fingerprinting Passif d'OS (`src/os_detect.c`)
Identifie le système d'exploitation d'un hôte de manière non intrusive, en analysant le trafic sortant.

*   **Méthode :** L'analyse se base sur le premier paquet `TCP SYN` émis par une adresse IP, capturé par la fonction `os_detect_on_tcp_syn()` dans `analyzer.c`.
*   **Signatures :** Une combinaison de paramètres est utilisée pour créer une empreinte unique :
    *   Le **TTL initial** du paquet IP.
    *   La **taille de la fenêtre TCP** (Window Size).
    *   La présence et l'ordre des **options TCP** (ex: MSS, SACK, Timestamps, Window Scale).
*   **Classification :** Ces signatures sont comparées à une base de connaissances interne pour distinguer Windows, Linux, macOS/BSD et les équipements réseau/embarqués. La fonction `guess_os_for_ip()` fournit le résultat final, utilisant un fallback basé sur le TTL si aucune signature SYN n'a été trouvée.

### E. Mappage des Protocoles (`src/protocols.c`)
Ce module utilitaire enrichit les données en traduisant les numéros de ports bruts en noms de services lisibles par l'homme.

*   **Fichier de Configuration :** Il utilise un fichier texte simple (`data/services.txt`) pour le mappage.
*   **Support Étendu :** Il inclut par défaut les services IT courants (HTTP, SSH, etc.) ainsi que de nombreux protocoles industriels (OT) comme Modbus, EtherNet/IP, Profinet, DNP3, et BACnet.

---

## 4. Instructions de Compilation

Le projet utilise un `Makefile` robuste qui gère automatiquement les dépendances et la création des répertoires.

**Prérequis :**
* `gcc` (Compilateur GNU)
* `libpcap-dev` (Bibliothèque de capture réseau)

**Compilation :**
Dans le répertoire racine du projet :

```bash
make all
```
Ceci va :

    Créer les dossiers build/ et bin/.

    Compiler les sources de src/ en objets dans build/.

    Lier l'exécutable final dans bin/nexalto_analyzer.

Nettoyage : Pour supprimer les fichiers générés :

```Bash

make clean
```
## 5. Utilisation

**Syntaxe :**

```bash

./bin/nexalto_analyzer <capture.pcap> [services.txt]
```


**Arguments :**

    capture.pcap : Chemin vers le fichier de capture (format PCAP ou PCAPNG).

    [services.txt] (Optionnel) : Chemin personnalisé vers le fichier de définition des protocoles. Par défaut : data/services.txt.

Exemple :
```bash

./bin/nexalto_analyzer captures/usine_capture.pcap
```


## 6. Fichiers de Sortie (Livrables)

L'outil génère quatre fichiers distincts après l'analyse :

    assets.json : Cartographie hiérarchique du réseau.

        Liste les sous-réseaux identifiés (CIDR).

        Détaille chaque hôte : IP, MACs, OS détecté, et protocoles actifs.

    routers.json : Catalogue des équipements d'interconnexion.

        Liste les routeurs détectés avec leur ID (ex: Router01), leurs adresses MAC et les IP associées (interfaces).

    assets.csv : Export plat pour tableur.

        Colonnes : subnet, ip, macs, router_id, protocols, os.

    external.csv : Liste des adresses IP publiques/externes détectées.

## 7. Points Clés de la Logique

    La "Quarantaine par Buckets" : L'analyseur évite l'"Explosion de Routeurs" (faux positifs) en ségréguant strictement les types de trafic. Le trafic Multicast (224.x.x.x) et Link-Local (169.254.x.x) est autorisé pour la visibilité de l'inventaire, mais est strictement ignoré par le moteur de topologie.

    Le Veto TTL & APIPA : L'outil distingue intelligemment le trafic de routage réel du trafic de découverte locale.

        TTL=1 (mDNS, SSDP) est ignoré pour la détection de routeur.

        Tout candidat routeur ne possédant que des adresses APIPA est automatiquement disqualifié.

## 8. Points pour améliorer le projet

*   **i. Agrégation des adresses publiques :** Implémenter une logique pour regrouper les adresses IP publiques en sous-réseaux plausibles, en se basant sur un seuil minimal d'IPs détectées par sous-réseau supposé, afin de réduire le bruit dans la liste des hôtes externes.

*   **ii. IPv6 et tentative de liaison avec les données IPv4** : Tracer le traffic IPv6
et le mapper aux données IPv4 pour une meilleure cloture.