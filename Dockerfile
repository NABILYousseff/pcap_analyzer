## Étape 1 : Compilation (Builder)
FROM gcc:12-bookworm AS builder

# Installation des dépendances de compilation
RUN apt-get update && apt-get install -y \
    libpcap-dev \
    make \
    && rm -rf /var/lib/apt/lists/*

# Préparation du dossier de travail
WORKDIR /usr/src/app

# Copie des fichiers sources et de configuration
COPY Makefile .
COPY include/ ./include/
COPY src/ ./src/
COPY data/ ./data/

# Compilation (Le binaire sera dans /usr/src/app/bin/nexalto_analyzer)
RUN make

## Étape 2 : Image Finale (Runtime)
FROM debian:bookworm-slim

# Installation uniquement de la librairie d'exécution (pas de GCC, pas de sources)
RUN apt-get update && apt-get install -y \
    libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copie du binaire depuis l'étape de build
COPY --from=builder /usr/src/app/bin/nexalto_analyzer /app/nexalto_analyzer

# Copie du fichier de services par défaut
COPY --from=builder /usr/src/app/data/ /app/data/

RUN mkdir -p /pcaps 

RUN echo '#!/bin/sh\ncd /pcaps\nexec /app/nexalto_analyzer "$@"  /app/data/services.txt /app/data/ethertypes.txt /app/data/oui.txt' > /app/entrypoint.sh \
    && chmod +x /app/entrypoint.sh

# Création d'un volume pour les fichiers PCAP (point de montage)
VOLUME /pcaps

# Point d'entrée : l'outil s'exécute directement
ENTRYPOINT ["/app/entrypoint.sh"]

# Commande par défaut (affiche l'usage si aucun argument n'est donné)
CMD []
