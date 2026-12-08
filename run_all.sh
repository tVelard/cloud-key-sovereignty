#!/bin/bash
# Démarre l'environnement Docker puis déroule les 4 TP à la suite dans le conteneur "tp".
# Usage : ./run_all.sh            -> TP1 à TP4
#         ./run_all.sh 3          -> seulement le TP3
set -e
cd "$(dirname "$0")"

# output/ est créé ici : s'il manquait, Docker le créerait en root et les TP ne pourraient pas y écrire.
mkdir -p output
docker compose up -d --build   # attend que LocalStack soit prêt (healthcheck)

run() { docker compose exec tp "$@"; }

for n in ${*:-1 2 3 4}; do
  echo; echo "################ TP$n ################"
  case $n in
    1) run python /app/src/tp1_kms.py ;;
    2) run /app/src/tp2_hsm.sh ;;
    3) run python /app/src/tp3_byok.py ;;
    4) run tp4_hyoe ;;
    *) echo "TP inconnu : $n (attendu 1 à 4)"; exit 1 ;;
  esac
done
