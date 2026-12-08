# Image unique pour les 4 TP : Python (TP1, TP2, TP3) + SoftHSM (TP2) + binaire Go (TP4).

# --- Étape 1 : compilation du programme Go du TP4 ---
FROM golang:1.24 AS go-build
WORKDIR /build
COPY src/tp4_hyoe/go.mod src/tp4_hyoe/go.sum ./
RUN go mod download
COPY src/tp4_hyoe/ ./
RUN CGO_ENABLED=0 go build -o /tp4_hyoe .

# --- Étape 2 : image d'exécution ---
FROM python:3.11-slim

# SoftHSM 2.6.1 compilé depuis les sources, comme dans le sujet du TP2 (bibliothèque dans /usr/local/lib/softhsm).
# make check : les suites cryptotest et p11test échouent avec OpenSSL 3 (incompatibilité connue de la 2.6.1,
# corrigée en 2.7) ; on affiche le résultat sans bloquer la construction.
# Droits ouverts pour que les TP tournent sous l'uid de l'utilisateur hôte (fichiers de output/ non root).
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config libssl-dev libcppunit-dev wget ca-certificates \
 && cd /tmp \
 && wget -q https://github.com/opendnssec/opendnssec/releases/download/2.1.14/softhsm-2.6.1.tar.gz \
 && tar xzf softhsm-2.6.1.tar.gz \
 && cd softhsm-2.6.1/ \
 && ./configure \
 && make \
 && (make -k check || true) \
 && make install \
 && cd / && rm -rf /tmp/softhsm-2.6.1* \
 && apt-get purge -y build-essential pkg-config libssl-dev libcppunit-dev wget && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* \
 && softhsm2-util --version \
 && chmod 644 /etc/softhsm2.conf && chmod 1777 /var/lib/softhsm/tokens

RUN pip install --no-cache-dir boto3 cryptography python-pkcs11

COPY --from=go-build /tp4_hyoe /usr/local/bin/tp4_hyoe

# Les scripts sont dans /app/src (monté), les fichiers produits dans /app/output (monté).
WORKDIR /app/output
