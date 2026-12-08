#!/bin/bash
# TP2 - HSM : déroule tout le TP dans le conteneur "tp".
#   partie 3 : initialisation du token en ligne de commande (softhsm2-util)
#   partie 4 : manipulations PKCS#11 en Python (tp2_hsm.py)
#   fin      : suppression du token, pour que le script soit relançable
set -e
echo "===== 3.1 =====";  softhsm2-util --show-slots
# 3.2 : séparation des rôles, le SO (so-pin) administre le token, le User (pin) utilise les clés.
echo "===== 3.2 =====";  softhsm2-util --init-token --slot 0 --label "my token" --pin 1234 --so-pin 5678
# 3.3 : le token est réassigné à un nouveau slot et reçoit un numéro de série généré automatiquement.
echo "===== 3.3 =====";  softhsm2-util --show-slots
python "$(dirname "$0")/tp2_hsm.py"
echo "===== Fin : suppression du token ====="
softhsm2-util --delete-token --token "my token"
softhsm2-util --show-slots
